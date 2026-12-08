import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { SafeAreaTopScrim } from "@hatch/space-sdk/client";
import { actionFields } from "@hatch/space-sdk/fields" with { type: "macro" };
import { api, type ApiResponse } from "./api";
import type { Actions } from "../../server/src/actions";

const FIELDS = actionFields<typeof Actions>();

type Provider = ApiResponse<typeof api, "getCatalog">["providers"][number];
type Run = ApiResponse<typeof api, "listRuns">["runs"][number];
type Sample = ApiResponse<typeof api, "getSampleInfo">["samples"][number];
type Job = ApiResponse<typeof api, "getQueueStatus">["jobs"][number];

const GROUPS = [
  { key: "privacy", header: "Privacy & Ad Blocking" },
  { key: "threats", header: "Threat Blocking Only" },
  { key: "unfiltered", header: "Unfiltered (No Blocking)" },
] as const;

const GROUP_ORDER: Record<string, number> = { privacy: 0, threats: 1, unfiltered: 2, custom: 3 };

function groupHeader(key: string): string {
  return GROUPS.find((g) => g.key === key)?.header ?? "Custom providers";
}

function fmtElapsed(startedAt: string | null, now: number): string {
  if (!startedAt) return "0:00";
  const s = Math.max(0, Math.floor((now - new Date(startedAt).getTime()) / 1000));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}

function JobChip({ job, position }: { job: Job; position?: number }) {
  const base = "rounded border px-1.5 py-0.5 font-mono text-[10px]";
  switch (job.status) {
    case "running":
      return <span className={`${base} border-[var(--accent)] text-[var(--accent)]`}>RUNNING</span>;
    case "queued":
      return (
        <span className={`${base} border-[var(--accent-amber)] text-[var(--accent-amber)]`}>
          QUEUED{position ? ` · #${position} IN LINE` : ""}
        </span>
      );
    case "complete":
      return <span className={`${base} border-[var(--border)] text-[var(--dim)]`}>COMPLETE</span>;
    case "failed":
      return <span className={`${base} border-[var(--accent-red)] text-[var(--accent-red)]`}>FAILED / UNTESTABLE</span>;
    default:
      return <span className={`${base} border-[var(--border)] text-[var(--dim)]`}>CANCELLED</span>;
  }
}

const CATEGORIES = [
  { key: "ads", label: "Ads" },
  { key: "trackers", label: "Trackers" },
  { key: "malware", label: "Malware / phishing" },
  { key: "nrd", label: "Newly registered" },
] as const;

type CatKey = (typeof CATEGORIES)[number]["key"];

function pct(blocked: number, tested: number): number | null {
  if (tested <= 0) return null;
  return Math.round((blocked / tested) * 1000) / 10;
}

/** 95% Wilson score interval for a proportion, in percent points. */
function wilson(blocked: number, tested: number): string | null {
  if (tested <= 0) return null;
  const z = 1.96;
  const p = blocked / tested;
  const denom = 1 + (z * z) / tested;
  const centre = (p + (z * z) / (2 * tested)) / denom;
  const margin = (z * Math.sqrt((p * (1 - p)) / tested + (z * z) / (4 * tested * tested))) / denom;
  const lo = Math.max(0, Math.round((centre - margin) * 1000) / 10);
  const hi = Math.min(100, Math.round((centre + margin) * 1000) / 10);
  return `95% CI ${lo}–${hi}%`;
}

function barColor(p: number | null): string {
  if (p === null || p === 0) return "var(--border)";
  if (p >= 70) return "var(--accent)";
  if (p >= 30) return "var(--accent-amber)";
  return "#e07856";
}

function ScoreBar({ label, blocked, tested, ci }: { label: string; blocked: number; tested: number; ci?: boolean }) {
  const p = pct(blocked, tested);
  const ciText = ci ? wilson(blocked, tested) : null;
  return (
    <div className="min-w-0">
      <div className="flex items-baseline justify-between gap-2">
        <span className="text-xs text-[var(--dim)]">{label}</span>
        <span className="font-mono text-xs text-[var(--text)]">
          {p === null ? "—" : `${p}%`}
          <span className="text-[var(--dim)]"> {blocked}/{tested}</span>
        </span>
      </div>
      <div className="mt-1 h-1.5 rounded-full bg-[var(--border)]" role="img" aria-label={`${label}: ${blocked} of ${tested} blocked`}>
        <div className="h-1.5 rounded-full transition-all" style={{ width: `${p ?? 0}%`, background: barColor(p) }} />
      </div>
      {ciText && <p className="mt-0.5 font-mono text-[10px] text-[var(--dim)]">{ciText}</p>}
    </div>
  );
}

function catScore(run: Run, cat: CatKey): { blocked: number; tested: number } {
  switch (cat) {
    case "ads": return { blocked: run.ads_blocked, tested: run.ads_tested };
    case "trackers": return { blocked: run.trackers_blocked, tested: run.trackers_tested };
    case "malware": return { blocked: run.malware_blocked, tested: run.malware_tested };
    case "nrd": return { blocked: run.nrd_blocked, tested: run.nrd_tested };
  }
}

function fmtTime(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleString(undefined, { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
}

/** Distance bands for the cached-lookup median (DNS Robot's bands,
 *  drawn from distance: ≤75ms Fast, ≤200ms Fair, beyond that Slow).
 *  A label only — latency is informational and worth 0 points. */
function latencyBand(ms: number | null): { label: string; color: string } | null {
  if (ms === null) return null;
  if (ms <= 75) return { label: "Fast", color: "var(--accent)" };
  if (ms <= 200) return { label: "Fair", color: "var(--accent-amber)" };
  return { label: "Slow", color: "#e07856" };
}

function LatencyBandChip({ ms }: { ms: number | null }) {
  const band = latencyBand(ms);
  if (!band) return null;
  return (
    <span className="rounded border px-1.5 py-0.5 font-mono text-[10px]" style={{ borderColor: band.color, color: band.color }}>
      {band.label.toUpperCase()}
    </span>
  );
}

function scoreLabel(run: Run): string {
  if (run.score !== null) return String(run.score);
  if (run.score_status === "control" || run.scope === "Control") return "Control";
  if (run.score_status === "unreliable") return "Unreliable";
  if (run.score_status === "high-overblock") return "High overblock";
  if (run.score_status === "legacy") return "Legacy";
  return "Incomplete";
}

/** Letter grade derived from the composite score — display only
 *  (idea from the DNS.ULTIMATE benchmark panel). The score, band, and
 *  formula are untouched; this is just a second rendering of the
 *  same number. */
function letterGrade(score: number | null): string | null {
  if (score === null) return null;
  if (score >= 90) return "A+";
  if (score >= 82) return "A";
  if (score >= 74) return "B+";
  if (score >= 66) return "B";
  if (score >= 55) return "C";
  if (score >= 40) return "D";
  return "F";
}

function gradeColor(grade: string): string {
  if (grade.startsWith("A")) return "var(--accent)";
  if (grade.startsWith("B")) return "#7bc47f";
  if (grade === "C") return "var(--accent-amber)";
  if (grade === "D") return "#e07856";
  return "var(--accent-red)";
}

function GradeChip({ score }: { score: number | null }) {
  const g = letterGrade(score);
  if (!g) return null;
  return (
    <span
      className="rounded border px-1.5 py-0.5 font-mono text-[10px] font-bold"
      style={{ borderColor: gradeColor(g), color: gradeColor(g) }}
      title={`Letter grade ${g} — derived from the composite score, display only`}
    >
      {g}
    </span>
  );
}

/** Derived display figures (not scored, no new measurements):
 *  Reliability = 100 × (1 − error_rate); Safe Accuracy = share of
 *  overblock Tier-1+Tier-2 domains that resolved (were allowed). */
function reliabilityPct(run: Run): number | null {
  if (run.error_rate === null) return null;
  return Math.round((1 - run.error_rate) * 1000) / 10;
}

function safeAccuracyPct(run: Run): number | null {
  const tested = run.tier1_tested + run.tier2_tested;
  if (tested <= 0) return null;
  const allowed = tested - run.tier1_blocked - run.tier2_blocked;
  return Math.round((allowed / tested) * 1000) / 10;
}

function bandColor(band: string | null): string {
  switch (band) {
    case "Excellent": return "var(--accent)";
    case "Strong": return "#7bc47f";
    case "Moderate": return "var(--accent-amber)";
    case "Limited": return "#e07856";
    default: return "var(--accent-red)";
  }
}

function ScoreBadge({ run, large }: { run: Run; large?: boolean }) {
  if (run.score === null) {
    return (
      <span className={`inline-flex items-center rounded border border-[var(--border)] px-2 py-1 font-mono ${large ? "text-base" : "text-xs"} text-[var(--dim)]`}>
        {scoreLabel(run)}
      </span>
    );
  }
  return (
    <span className="inline-flex items-baseline gap-2">
      <span className={`font-mono font-bold ${large ? "text-3xl" : "text-xl"}`} style={{ color: bandColor(run.band) }}>{run.score}</span>
      {run.band && <span className="font-mono text-xs" style={{ color: bandColor(run.band) }}>{run.band}</span>}
      <GradeChip score={run.score} />
    </span>
  );
}

function StatusBadges({ run }: { run: Run }) {
  return (
    <span className="inline-flex flex-wrap gap-1">
      <span className="rounded border border-[var(--border)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--dim)]">{run.scope || "—"}</span>
      {run.score_status === "partial" && <span className="rounded border border-[var(--accent-amber)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-amber)]">PARTIAL</span>}
      {(run.score_status === "incomplete" || (run.score === null && run.is_baseline)) && run.score_status !== "control" && (
        <span className="rounded border border-[var(--accent-amber)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-amber)]">INCOMPLETE</span>
      )}
      {run.degraded && <span className="rounded border border-[var(--accent-red)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-red)]">DEGRADED</span>}
      {run.score_status === "unreliable" && <span className="rounded border border-[var(--accent-red)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-red)]">UNRELIABLE</span>}
      {run.score_status === "high-overblock" && <span className="rounded border border-[var(--accent-red)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-red)]">HIGH OVERBLOCK — score withheld</span>}
      {run.scoring_version === 2 && <span className="rounded border border-[var(--border)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--dim)]">v2 SCORE</span>}
      {run.runner_config_version === "legacy" && run.scoring_version >= 3 && (
        <span className="rounded border border-[var(--border)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--dim)]" title="Measured with the pre-speedup runner (single worker, concurrency 5) — this job was already queued when the fast runner deployed, so it finished under the parameters it started with">LEGACY RUNNER</span>
      )}
      {run.throttle_retries > 0 && (
        <span className="rounded border border-[var(--accent-amber)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-amber)]" title="Rate-limit responses (HTTP 429 / rate-limit 503) that were retried with backoff. A query that succeeds on retry is not an error and does not count toward this run's error rate.">
          {run.throttle_retries} THROTTLE RETR{run.throttle_retries === 1 ? "Y" : "IES"} — not errors
        </span>
      )}
      {run.is_baseline && <span className="rounded border border-[var(--accent-amber)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-amber)]">LEGACY v1 · Dec 3, 2026</span>}
      {run.is_custom && <span className="rounded border border-[var(--border)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--dim)]">CUSTOM</span>}
    </span>
  );
}

function SubPills({ run }: { run: Run }) {
  const threatsOnly = run.scope === "Security-Only";
  return (
    <span className="inline-flex flex-wrap gap-1 font-mono text-[10px]">
      <span className="rounded bg-[var(--bg)] border border-[var(--border)] px-1.5 py-0.5">Security {run.security_score ?? "—"}/50</span>
      {threatsOnly ? (
        <span className="rounded bg-[var(--bg)] border border-[var(--border)] px-1.5 py-0.5 text-[var(--dim)]">Privacy n/a — threats-only scope</span>
      ) : (
        <span className="rounded bg-[var(--bg)] border border-[var(--border)] px-1.5 py-0.5">Privacy {run.privacy_score ?? "—"}/40</span>
      )}
      {run.scoring_version >= 3 ? (
        <span className="rounded bg-[var(--bg)] border border-[var(--border)] px-1.5 py-0.5 text-[var(--dim)]">Latency informational — not scored{run.latency_unreliable ? " · measured under load" : ""}</span>
      ) : run.latency_unreliable ? (
        <span className="rounded bg-[var(--bg)] border border-[var(--accent-amber)] px-1.5 py-0.5 text-[var(--accent-amber)]">Performance excluded — latency unreliable</span>
      ) : (
        <span className="rounded bg-[var(--bg)] border border-[var(--border)] px-1.5 py-0.5">Performance {run.performance_score ?? "—"}/10</span>
      )}
    </span>
  );
}

function download(filename: string, content: string, type: string) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

/**
 * True when an action request died in transit (proxy timeout / network drop)
 * instead of the server reporting a real failure. A full test run takes
 * minutes — longer than the ~120s action-request limit — so the request
 * often dies while the server keeps working and saves the run anyway. In
 * that case the saved row is the source of truth, not the request.
 */
function outcomeUnknownMsg(msg: string): boolean {
  const m = msg.toLowerCase();
  return (
    m.includes("could not confirm") ||
    m.includes("failed to fetch") ||
    m.includes("load failed") ||
    // The SDK's wording for a 429/5xx from the action proxy: the request
    // died in transit, which says nothing about whether the run saved.
    m.includes("busy right now")
  );
}

const DETAIL_LABELS: Record<string, string> = {
  ads: "Ads", trackers: "Trackers", malware: "Malware / phishing (combined)",
  malware_phish: "↳ from phishing feeds (informational)", malware_c2: "↳ from malware / C2 list (informational)",
  nrd: "Newly registered",
  custom: "Your domains", overblock1: "Should resolve — Tier 1 (blocked = false positive)",
  overblock2: "Should resolve — Tier 2 (blocked = false positive)", cname: "CNAME-cloaked trackers",
  dnssec: "DNSSEC checks", aaaa: "AAAA spot-check",
};

const SOURCE_LABELS: Record<string, string> = {
  "phishing-db": "Phishing.Database",
  "cert-pl": "CERT.PL",
  openphish: "OpenPhish",
  "blocklist-malware": "Blocklist Project — malware",
  "hagezi-nrd7": "HaGeZi NRD",
  d3ward: "d3ward toolz test hosts",
  windowsspyblocker: "WindowsSpyBlocker telemetry",
  curated: "Curated list",
};

const SAMPLE_CAT_LABELS: Record<string, string> = {
  ads: "Ads",
  trackers: "Trackers",
  malware: "Malware / phishing",
  nrd: "Newly registered",
  overblock1: "Should resolve — Tier 1",
  overblock2: "Should resolve — Tier 2",
  cname: "CNAME-cloaked trackers",
};

function sourceLabel(source: string | undefined): string {
  if (!source) return "Unknown source (pre-provenance run)";
  return SOURCE_LABELS[source] ?? source;
}

function rcodeName(rcode: number | null | undefined): string {
  if (rcode === null || rcode === undefined) return "unreachable";
  switch (rcode) {
    case 0: return "NOERROR (0)";
    case 2: return "SERVFAIL (2)";
    case 3: return "NXDOMAIN (3)";
    case 5: return "REFUSED (5)";
    default: return `rcode ${rcode}`;
  }
}

export function App() {
  const queryClient = useQueryClient();
  const [actionError, setActionError] = useState<string | null>(null);
  const [customText, setCustomText] = useState("");
  const [cpLabel, setCpLabel] = useState("");
  const [cpUrl, setCpUrl] = useState("");
  const [cpMessage, setCpMessage] = useState<string | null>(null);
  const [compareIds, setCompareIds] = useState<number[]>([]);
  const [detailRunId, setDetailRunId] = useState<number | null>(null);
  const [samplesOpen, setSamplesOpen] = useState(false);
  const [sampleShowAll, setSampleShowAll] = useState(false);
  const [diffPair, setDiffPair] = useState<[number, number] | null>(null);
  const [refreshingSamples, setRefreshingSamples] = useState(false);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const workerCallsInFlight = useRef(0);

  const catalog = useQuery({ queryKey: ["catalog"], queryFn: () => api.getCatalog({}) });
  // The queue lives on the server, so this query is the live status feed:
  // fast polling while anything is queued/running, slow otherwise.
  const queueQ = useQuery({
    queryKey: ["queue"],
    queryFn: () => api.getQueueStatus({}),
    refetchInterval: (q) => {
      const d = q.state.data;
      const active = d ? d.jobs.some((j) => j.status === "queued" || j.status === "running") : false;
      return active ? 2500 : 10000;
    },
  });
  const queueJobs = useMemo(() => queueQ.data?.jobs ?? [], [queueQ.data]);
  const queueActive = queueJobs.some((j) => j.status === "queued" || j.status === "running");
  const anyRunning = queueJobs.some((j) => j.status === "running");
  const baselineActive = queueJobs.some(
    (j) => j.kind === "baseline" && (j.status === "queued" || j.status === "running"),
  );

  // While the queue is active, poll for saved runs so results land on the
  // page the moment a job finishes — never behind a manual refresh.
  const anyBusy = queueActive || refreshingSamples;

  const runsQ = useQuery({
    queryKey: ["runs"],
    queryFn: () => api.listRuns({ limit: 300 }),
    refetchInterval: anyBusy ? 4000 : false,
  });
  const samplesQ = useQuery({
    queryKey: ["samples"],
    queryFn: () => api.getSampleInfo({}),
    refetchInterval: anyBusy ? 8000 : false,
  });
  const customsQ = useQuery({ queryKey: ["customs"], queryFn: () => api.listCustomProviders({}) });
  const detailQ = useQuery({
    queryKey: ["run-detail", detailRunId],
    queryFn: () => api.getRunDetail({ runId: detailRunId ?? 0 }),
    enabled: detailRunId !== null,
  });
  const diffQ = useQuery({
    queryKey: ["run-diff", diffPair],
    queryFn: () => api.diffRuns({ runA: diffPair?.[0] ?? 0, runB: diffPair?.[1] ?? 0 }),
    enabled: diffPair !== null,
  });
  const sampleDomainsQ = useQuery({
    queryKey: ["sample-domains"],
    queryFn: () => api.getSampleDomains({}),
    enabled: samplesOpen,
  });

  const runs = useMemo(() => runsQ.data?.runs ?? [], [runsQ.data]);
  const providers = useMemo(() => catalog.data?.providers ?? [], [catalog.data]);

  // Fire the server-side queue workers. Their requests routinely
  // outlive the client-side timeout — that is fine: the workers keep
  // draining the queue server-side and the job rows are the status.
  // The queue runs up to TWO workers at once (never two jobs on the
  // same provider network), so keep up to two worker calls in flight;
  // the counter only prevents this page from stacking duplicates.
  const kickWorker = () => {
    while (workerCallsInFlight.current < 2) {
      workerCallsInFlight.current++;
      void api
        .processQueue({})
        .catch(() => { /* a dead request doesn't stop the server worker */ })
        .finally(() => {
          workerCallsInFlight.current--;
          void queryClient.invalidateQueries({ queryKey: ["queue"] });
          void queryClient.invalidateQueries({ queryKey: ["runs"] });
        });
    }
  };

  // Resume the worker whenever the queue has work and this page isn't
  // already waiting on a worker call (e.g. after a page reload).
  useEffect(() => {
    if (queueActive) kickWorker();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queueJobs]);

  // 1s ticker for the running job's elapsed clock.
  useEffect(() => {
    if (!anyRunning) return;
    const t = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(t);
  }, [anyRunning]);

  // Prefer the latest v3-scored run per provider once one exists
  // (overhaul item 8): pre-v3 runs keep their stored scores but stop
  // headlining the provider as soon as a v3 run lands.
  const latestByKey = useMemo(() => {
    const m = new Map<string, Run>();
    for (const r of runs) {
      const cur = m.get(r.provider_key);
      if (!cur) { m.set(r.provider_key, r); continue; }
      if (cur.scoring_version < 3 && r.scoring_version >= 3) m.set(r.provider_key, r);
    }
    return m;
  }, [runs]);

  const jobByKey = useMemo(() => {
    const m = new Map<string, Job>();
    for (const j of queueJobs) {
      if ((j.status === "queued" || j.status === "running") && !m.has(j.provider_key)) m.set(j.provider_key, j);
    }
    return m;
  }, [queueJobs]);

  const queuePosition = useMemo(() => {
    const m = new Map<number, number>();
    let pos = 0;
    for (const j of queueJobs) {
      if (j.status === "queued" || j.status === "running") {
        pos++;
        m.set(j.id, pos);
      }
    }
    return m;
  }, [queueJobs]);

  const groupOfRun = (r: Run): string => providers.find((p) => p.key === r.provider_key)?.group ?? "custom";

  const leaderboard = useMemo(() => {
    const latest = [...latestByKey.values()];
    return latest.sort((a, b) => {
      const sa = a.score ?? -1;
      const sb = b.score ?? -1;
      if (sb !== sa) return sb - sa;
      return (b.security_score ?? 0) - (a.security_score ?? 0);
    });
  }, [latestByKey]);

  // Latency comparison chart rows: latest run per provider with a
  // reliable cached median, fastest first. Unreliable or unmeasured
  // providers are excluded and named in the note under the chart.
  const latencyRows = useMemo(
    () =>
      leaderboard
        .filter((r) => r.latency_median_ms !== null && !r.latency_unreliable)
        .sort((a, b) => (a.latency_median_ms ?? 0) - (b.latency_median_ms ?? 0)),
    [leaderboard],
  );
  const latencyExcluded = useMemo(
    () => leaderboard.filter((r) => r.latency_median_ms === null || !!r.latency_unreliable),
    [leaderboard],
  );
  const latencyScale = Math.max(1, ...latencyRows.map((r) => r.latency_p95_ms ?? r.latency_median_ms ?? 0));

  const customDomains = useMemo(() => {
    const parts = customText.split(/[\s,;]+/).map((s) => s.trim().toLowerCase()).filter((s) => s.includes("."));
    return [...new Set(parts)].slice(0, 50);
  }, [customText]);

  const invalidate = () => {
    void queryClient.invalidateQueries({ queryKey: ["runs"] });
    void queryClient.invalidateQueries({ queryKey: ["samples"] });
    void queryClient.invalidateQueries({ queryKey: ["customs"] });
  };

  type RunOutcome = { settled: boolean; failure: string | null };

  type EnqueueItem = { providerKey?: string; dohUrl?: string; label?: string };

  /** Enqueue test jobs server-side and kick the queue worker. */
  const enqueue = async (items: EnqueueItem[], kind: "single" | "baseline" = "single") => {
    setActionError(null);
    try {
      await api.enqueueTests({
        items,
        kind,
        customDomains: customDomains.length > 0 ? customDomains : undefined,
      });
      void queryClient.invalidateQueries({ queryKey: ["queue"] });
      kickWorker();
    } catch (e) {
      setActionError(e instanceof Error ? e.message : String(e));
    }
  };

  const enqueueAll = (kind: "single" | "baseline") => {
    const items: EnqueueItem[] = providers.map((p) => ({ providerKey: p.key }));
    if (kind === "single") {
      for (const c of customsQ.data?.providers ?? []) items.push({ dohUrl: c.doh_url, label: c.label });
    }
    void enqueue(items, kind);
  };

  const cancelJobMut = useMutation({
    mutationFn: (id: number) => api.cancelJob({ jobId: id }),
    onSuccess: (r) => {
      void queryClient.invalidateQueries({ queryKey: ["queue"] });
      if (!r.ok) setActionError(r.message);
    },
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const startRefreshSamples = async () => {
    setActionError(null);
    setRefreshingSamples(true);
    const beforeStamp = JSON.stringify((samplesQ.data?.samples ?? []).map((s) => s.fetched_at));
    const outcome: RunOutcome = { settled: false, failure: null };
    void api
      .refreshSamples({})
      .then(() => { outcome.settled = true; })
      .catch((e: unknown) => {
        outcome.settled = true;
        outcome.failure = e instanceof Error ? e.message : String(e);
      });
    let changed = false;
    const deadline = Date.now() + 12 * 60 * 1000;
    while (Date.now() < deadline) {
      if (outcome.settled && outcome.failure === null) break;
      if (outcome.settled && outcome.failure !== null && !outcomeUnknownMsg(outcome.failure)) break;
      await sleep(4000);
      try {
        const data = await queryClient.fetchQuery({
          queryKey: ["samples"],
          queryFn: () => api.getSampleInfo({}),
          staleTime: 0,
        });
        if (JSON.stringify(data.samples.map((s) => s.fetched_at)) !== beforeStamp) { changed = true; break; }
      } catch { /* keep waiting */ }
    }
    if (!changed && outcome.failure !== null && !outcomeUnknownMsg(outcome.failure)) {
      setActionError(outcome.failure);
    } else if (!changed && outcome.failure !== null) {
      setActionError("Sample refresh didn't complete — the connection gave out and no new sample set was saved. Try again.");
    } else if (!changed && !outcome.settled) {
      setActionError("Sample refresh is still running on the server — the new samples will appear here on their own when the rebuild finishes.");
    }
    invalidate();
    setRefreshingSamples(false);
  };


  const exportMut = useMutation({
    mutationFn: () => api.exportRuns({}),
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const validateMut = useMutation({
    mutationFn: (url: string) => api.validateProvider({ dohUrl: url }),
    onSuccess: (r) => setCpMessage(r.message),
    onError: (e) => setCpMessage(e instanceof Error ? e.message : String(e)),
  });

  const saveCustomMut = useMutation({
    mutationFn: async () => await api.saveCustomProvider({ label: cpLabel.trim(), dohUrl: cpUrl.trim() }),
    onSuccess: () => {
      invalidate();
      setCpMessage("Saved. Use its Test button to run the suite against it.");
    },
    onError: (e) => setCpMessage(e instanceof Error ? e.message : String(e)),
  });

  const deleteRunMut = useMutation({
    mutationFn: (id: number) => api.deleteRun({ runId: id }),
    onSuccess: invalidate,
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const deleteCustomMut = useMutation({
    mutationFn: (id: number) => api.deleteCustomProvider({ id }),
    onSuccess: invalidate,
    onError: (e) => setActionError(e instanceof Error ? e.message : String(e)),
  });

  const samples: Sample[] = samplesQ.data?.samples ?? [];
  const activeSetId = samplesQ.data?.sample_set_id ?? "";
  const sampleFor = (cat: string) => samples.find((s) => s.category === cat);
  const compareRuns = compareIds
    .map((id) => runs.find((r) => r.id === id))
    .filter((r): r is Run => !!r)
    .sort((a, b) => (GROUP_ORDER[groupOfRun(a)] ?? 3) - (GROUP_ORDER[groupOfRun(b)] ?? 3));
  const compareSampleMismatch = compareRuns.length > 1 && new Set(compareRuns.map((r) => r.sample_set_id)).size > 1;

  const historyGroups = useMemo(() => {
    const byGroup = new Map<string, Run[]>();
    for (const r of runs) {
      const g = groupOfRun(r);
      const arr = byGroup.get(g);
      if (arr) arr.push(r);
      else byGroup.set(g, [r]);
    }
    return [...byGroup.entries()]
      .sort((a, b) => (GROUP_ORDER[a[0]] ?? 3) - (GROUP_ORDER[b[0]] ?? 3))
      .map(([key, rows]) => ({ key, header: groupHeader(key), rows }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runs, providers]);

  const renderRunStats = (run: Run) => (
    <div className="mt-3">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <ScoreBadge run={run} />
        <StatusBadges run={run} />
        <SubPills run={run} />
      </div>
      <div className="mt-2 flex flex-wrap items-center gap-1 font-mono text-[10px]">
        <span className="text-[var(--dim)]">derived —</span>
        <span
          className="rounded bg-[var(--bg)] border border-[var(--border)] px-1.5 py-0.5"
          title="Reliability = 100 × (1 − error rate) for this run's scored suites. Computed from the stored error rate; display only, not part of the composite."
        >
          Reliability {reliabilityPct(run) !== null ? `${reliabilityPct(run)}%` : "—"}
        </span>
        <span
          className="rounded bg-[var(--bg)] border border-[var(--border)] px-1.5 py-0.5"
          title="Safe Accuracy = share of overblock Tier-1 + Tier-2 'should resolve' domains that actually resolved (were allowed). Computed from the stored overblock counts; display only, not part of the composite."
        >
          Safe accuracy {safeAccuracyPct(run) !== null ? `${safeAccuracyPct(run)}%` : "—"}
        </span>
        <span className="text-[var(--dim)]">display only — not scored</span>
      </div>
      <div className="mt-2 flex flex-wrap items-baseline gap-x-3 gap-y-1">
        {run.latency_median_ms !== null || run.latency_connect_ms !== null ? (
          <span className="font-mono text-sm">
            <span className="text-[var(--dim)]">latency —</span>{" "}
            {run.latency_connect_ms !== null && (
              <>connect <strong>{run.latency_connect_ms} ms</strong> <span className="text-[var(--dim)]">(fresh connection + first lookup) ·</span>{" "}</>
            )}
            {run.latency_median_ms !== null && (
              <>cached <strong>{run.latency_median_ms} ms</strong> <span className="text-[var(--dim)]">median</span>{" "}
                <LatencyBandChip ms={run.latency_median_ms} />{" "}
                <span className="text-[var(--dim)]">· min {run.latency_min_ms}{run.latency_p90_ms !== null ? ` · 9 in 10 within ${run.latency_p90_ms} ms` : ""} · p95 {run.latency_p95_ms} ·</span>{" "}</>
            )}
            {run.latency_uncached_median_ms !== null && (
              <>uncached <strong>{run.latency_uncached_median_ms} ms</strong> <span className="text-[var(--dim)]">median (new names)</span></>
            )}
            {run.latency_warm_median_ms !== null && (
              <> · warm repeat <strong>{run.latency_warm_median_ms} ms</strong>{" "}
                {run.latency_median_ms !== null && (
                  <span className="text-[var(--dim)]">
                    ({Math.round((run.latency_warm_median_ms - run.latency_median_ms) * 10) / 10 > 0 ? "+" : ""}
                    {Math.round((run.latency_warm_median_ms - run.latency_median_ms) * 10) / 10} ms vs cached — same 8 names asked again immediately, the pure cache-hit path)
                  </span>
                )}
              </>
            )}
          </span>
        ) : (
          <span className="font-mono text-sm text-[var(--dim)]">latency not measured in this run</span>
        )}
        {run.latency_pop && (
          <span className="font-mono text-xs text-[var(--dim)]">answered from <span className="text-[var(--text)]">{run.latency_pop}</span> (NSID)</span>
        )}
        {!!run.latency_probe_failures && (
          <span className="font-mono text-xs text-[var(--accent-amber)]">
            {run.latency_probe_failures} latency probe{run.latency_probe_failures === 1 ? "" : "s"} unanswered — counted as failures, never folded into the medians
          </span>
        )}
        {!!run.latency_unreliable && (
          <span className="font-mono text-xs text-[var(--accent-amber)]">
            latency unreliable{run.latency_note ? ` (${run.latency_note})` : ""}; re-run for a clean reading
          </span>
        )}
        {run.error_rate !== null && <span className="font-mono text-xs text-[var(--dim)]">errors {(run.error_rate * 100).toFixed(1)}%</span>}
        <span className="text-xs text-[var(--dim)]">{fmtTime(run.created_at)} · samples {run.sample_date || "—"} · {run.sample_set_id || "—"}</span>
      </div>
      <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-3 lg:grid-cols-4">
        {CATEGORIES.map((c) => {
          const s = catScore(run, c.key);
          return <ScoreBar key={c.key} label={c.label} blocked={s.blocked} tested={s.tested} ci={c.key === "malware" || c.key === "nrd"} />;
        })}
      </div>
      <div className="mt-3 grid grid-cols-2 gap-x-4 gap-y-3 lg:grid-cols-4">
        <ScoreBar label="Should resolve · Tier 1 (false +)" blocked={run.tier1_blocked} tested={run.tier1_tested} />
        <ScoreBar label="Should resolve · Tier 2 (false +)" blocked={run.tier2_blocked} tested={run.tier2_tested} />
        <div className="min-w-0">
          <div className="flex items-baseline justify-between gap-2">
            <span className="text-xs text-[var(--dim)]">DNSSEC validation</span>
            <span className="font-mono text-xs">{run.dnssec_level ? run.dnssec_level.toUpperCase() : run.dnssec_pass === null ? "—" : run.dnssec_pass ? "PASS" : "FAIL"}</span>
          </div>
          <div className="mt-1 h-1.5 rounded-full bg-[var(--border)]">
            <div className="h-1.5 rounded-full" style={{ width: run.dnssec_level === "pass" || run.dnssec_pass ? "100%" : run.dnssec_level === "partial" ? "50%" : "0%", background: run.dnssec_level === "partial" ? "var(--accent-amber)" : "var(--accent)" }} />
          </div>
          {run.dnssec_level === "partial" && <p className="mt-0.5 font-mono text-[10px] text-[var(--accent-amber)]">5 of 10 pts — one invalid domain not SERVFAIL&apos;d</p>}
        </div>
        {run.cname_tested !== null && run.cname_tested > 0 ? (
          <ScoreBar label="CNAME-cloaked trackers" blocked={run.cname_blocked ?? 0} tested={run.cname_tested} />
        ) : (
          <div className="min-w-0">
            <div className="flex items-baseline justify-between gap-2">
              <span className="text-xs text-[var(--dim)]">CNAME-cloaked trackers</span>
              <span className="font-mono text-xs text-[var(--dim)]">no verified set</span>
            </div>
          </div>
        )}
      </div>
      {run.custom_tested !== null && (
        <div className="mt-3 max-w-xs">
          <ScoreBar label="Your domains" blocked={run.custom_blocked ?? 0} tested={run.custom_tested} />
        </div>
      )}
      {(run.tier1_errors > 0 || run.tier2_errors > 0) && (
        <p className="mt-2 font-mono text-xs text-[var(--accent-amber)]" role="status">
          Resolution failures on should-resolve domains: {run.tier1_errors} Tier-1 · {run.tier2_errors} Tier-2 (SERVFAIL/timeout — recorded as failures to resolve core services, not counted as blocks or silently dropped)
        </p>
      )}
      {run.churn_note && <p className="mt-2 font-mono text-xs text-[var(--dim)]">{run.churn_note}</p>}
    </div>
  );

  const renderProviderCard = (p: Provider) => {
    const run = latestByKey.get(p.key);
    const job = jobByKey.get(p.key);
    return (
      <article key={p.key} className="rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0">
            <h3 className="text-base font-semibold leading-snug">{p.label}</h3>
            {p.tier && <p className="mt-0.5 font-mono text-xs text-[var(--accent-amber)]">{p.tier}</p>}
            <p className="mt-1 break-all font-mono text-xs text-[var(--dim)]">{p.dohUrl}</p>
            <p className="mt-1 font-mono text-xs text-[var(--dim)]">{p.ips} · DoT: {p.dot}</p>
          </div>
          <button
            type="button"
            aria-label={`Run test for ${p.label}`}
            disabled={!!job}
            onClick={() => void enqueue([{ providerKey: p.key }])}
            className="shrink-0 rounded-md bg-[var(--accent)] px-3 py-1.5 text-sm font-semibold text-black disabled:opacity-40"
          >
            {job ? (job.status === "running" ? "Running…" : "Queued…") : "Run test"}
          </button>
        </div>
        <p className="mt-2 text-sm text-[var(--dim)]">{p.note}</p>
        {job && (
          <p className="mt-2 font-mono text-xs text-[var(--accent-amber)]" role="status">
            {job.status === "running"
              ? `Running now — ${job.phase || "starting"} · ${job.queries_done}/${job.queries_total} queries · ${fmtElapsed(job.started_at, nowMs)} elapsed`
              : `Queued — #${queuePosition.get(job.id) ?? "—"} in line · watch the Test queue above`}
          </p>
        )}
        {run ? renderRunStats(run) : (
          <p className="mt-3 text-sm text-[var(--dim)]">
            No run yet — hit Run test.
            {(p.key === "quad9" || p.key === "quad9-unfiltered" || p.key === "dns4eu") &&
              " This provider has no baseline row: it was untested in the Dec 3 baseline run."}
          </p>
        )}
      </article>
    );
  };

  const renderLeaderboardTable = (rows: Run[]) => (
    <div className="mt-2 overflow-x-auto rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)]">
      <table className="w-full min-w-[760px] text-sm">
        <thead>
          <tr className="text-left text-[var(--dim)]">
            <th className="px-3 py-2 font-medium">#</th>
            <th className="px-3 py-2 font-medium">Provider</th>
            <th className="px-3 py-2 font-medium">Score</th>
            <th className="px-3 py-2 font-medium">Sub-scores</th>
            <th className="px-3 py-2 font-medium">Latency</th>
            <th className="px-3 py-2 font-medium">When</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => {
            const job = jobByKey.get(r.provider_key);
            return (
              <tr key={r.id} className="border-t border-[var(--border)] align-top">
                <td className="px-3 py-2 font-mono text-xs text-[var(--dim)]">{r.score !== null ? i + 1 : "—"}</td>
                <td className="px-3 py-2">
                  <span className="font-medium">{r.label}</span>
                  {job && (
                    <span className="ml-2 align-middle">
                      <JobChip job={job} position={queuePosition.get(job.id)} />
                    </span>
                  )}
                  <span className="mt-1 block"><StatusBadges run={r} /></span>
                </td>
                <td className="px-3 py-2"><ScoreBadge run={r} /></td>
                <td className="px-3 py-2"><SubPills run={r} /></td>
                <td
                  className="px-3 py-2 font-mono text-xs"
                  title={r.latency_median_ms !== null
                    ? `Cached median ${r.latency_median_ms} ms · p95 ${r.latency_p95_ms ?? "—"} ms${r.latency_warm_median_ms !== null ? ` · warm repeat ${r.latency_warm_median_ms} ms (same names asked again — pure cache-hit path)` : ""}${r.latency_uncached_median_ms !== null ? ` · uncached ${r.latency_uncached_median_ms} ms` : ""}${r.latency_connect_ms !== null ? ` · connect ${r.latency_connect_ms} ms` : ""} — measured from this server at run time, informational only (0 points)`
                    : undefined}
                >
                  {r.latency_median_ms !== null ? (
                    <>
                      {r.latency_median_ms} ms <LatencyBandChip ms={r.latency_median_ms} />
                      {r.latency_warm_median_ms !== null && <span className="block text-[var(--dim)]">warm repeat {r.latency_warm_median_ms} ms</span>}
                      {r.latency_uncached_median_ms !== null && <span className="block text-[var(--dim)]">uncached {r.latency_uncached_median_ms} ms</span>}
                      {r.latency_connect_ms !== null && <span className="block text-[var(--dim)]">connect {r.latency_connect_ms} ms</span>}
                      {r.latency_pop && <span className="block text-[var(--dim)]">answered from {r.latency_pop}</span>}
                    </>
                  ) : "—"}
                  {!!r.latency_unreliable && <span className="block text-[var(--accent-amber)]">unreliable{!!r.latency_probe_failures ? ` · ${r.latency_probe_failures} probes failed` : ""}</span>}
                  {activeSetId && r.sample_set_id && r.sample_set_id !== activeSetId && (
                    <span className="block text-[var(--accent-amber)]">older sample set ({r.sample_set_id})</span>
                  )}
                </td>
                <td className="px-3 py-2 font-mono text-xs">{fmtTime(r.created_at)}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );

  return (
    <div className="min-h-screen bg-[var(--bg)] text-[var(--text)]">
      <SafeAreaTopScrim backgroundColor="var(--bg)" />
      <main className="mx-auto max-w-6xl px-4 pb-16 pt-6">
        {/* Controls */}
        <section aria-label="Test controls">
          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              aria-label="Run all providers"
              disabled={providers.length === 0}
              onClick={() => enqueueAll("single")}
              className="rounded-md bg-[var(--accent)] px-4 py-2 text-base font-semibold text-black disabled:opacity-40"
            >
              Run all tests
            </button>
            <button
              type="button"
              aria-label="Re-baseline all providers on one shared sample set"
              disabled={baselineActive || providers.length === 0}
              onClick={() => enqueueAll("baseline")}
              className="rounded-md border border-[var(--border)] px-4 py-2 text-sm disabled:opacity-40"
            >
              {baselineActive ? "Re-baselining… (see queue)" : "Re-baseline all (shared samples)"}
            </button>
            <button
              type="button"
              aria-label="Refresh domain samples"
              disabled={refreshingSamples}
              onClick={() => void startRefreshSamples()}
              className="rounded-md border border-[var(--border)] px-4 py-2 text-sm disabled:opacity-40"
            >
              {refreshingSamples ? "Refreshing samples…" : "Refresh samples"}
            </button>
            <button
              type="button"
              aria-label="Export runs as JSON"
              disabled={exportMut.isPending}
              onClick={() => exportMut.mutate(undefined, { onSuccess: (r) => download("dns-runs.json", r.json, "application/json") })}
              className="rounded-md border border-[var(--border)] px-3 py-2 text-sm disabled:opacity-40"
            >
              Export JSON
            </button>
            <button
              type="button"
              aria-label="Export runs as CSV"
              disabled={exportMut.isPending}
              onClick={() => exportMut.mutate(undefined, { onSuccess: (r) => download("dns-runs.csv", r.csv, "text/csv") })}
              className="rounded-md border border-[var(--border)] px-3 py-2 text-sm disabled:opacity-40"
            >
              Export CSV
            </button>
          </div>
          <p className="mt-3 max-w-3xl text-sm text-[var(--dim)]">
            Every test runs server-side over DNS-over-HTTPS (RFC 8484, with EDNS so RFC 8914 Extended DNS Errors count).
            Latency is measured <strong className="text-[var(--text)]">from this server at run time</strong>. A domain only counts
            if <strong className="text-[var(--text)]">both unfiltered controls</strong> resolve it, so dead domains never inflate a
            score. Only genuine failures that survive every retry — SERVFAIL answers, non-rate-limit server errors, single-query
            timeouts — count as errors against the run's error rate. Rate-limit responses (HTTP 429, rate-limit 503) are treated
            as the test harness's own pacing fault: retried with backoff, tracked separately, and never charged as resolver errors.
          </p>
          {samples.length > 0 && (
            <p className="mt-2 font-mono text-xs text-[var(--dim)]" role="status">
              Samples ({samplesQ.data?.sample_set_id ?? "—"}):{" "}
              {samples.map((s) => `${s.category} ${s.valid_domains} valid${s.category === "malware" || s.category === "nrd" ? ` (of ${s.raw_count.toLocaleString()} in feeds, sampled ${s.source_date})` : ""}`).join(" · ")}
            </p>
          )}
          {samplesQ.isPending && <p className="mt-2 font-mono text-xs text-[var(--dim)]">Building sample sets from the live feeds — first load can take a bit…</p>}
          {actionError && <p className="mt-3 rounded-md border border-[var(--accent-red)] px-3 py-2 text-sm text-[var(--accent-red)]" role="alert">{actionError}</p>}
        </section>

        {/* Test queue */}
        <section aria-label="Test queue" className="mt-8 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h2 className="text-xl font-semibold">Test queue</h2>
            <span className="font-mono text-xs text-[var(--dim)]" role="status">
              {queueActive
                ? `${queueQ.data?.running ?? 0} running · ${queueQ.data?.queued ?? 0} queued — up to two at a time, never two on the same provider network`
                : "idle"}
            </span>
          </div>
          {queueJobs.length === 0 ? (
            <p className="mt-2 text-sm text-[var(--dim)]">
              Nothing queued. Start any test and it appears here with live progress. The queue lives on the server,
              so reloading the page shows the true queue — nothing is lost.
            </p>
          ) : (
            <ul className="mt-3 space-y-2">
              {queueJobs.map((j) => (
                <li key={j.id} className="rounded-md border border-[var(--border)] bg-[var(--bg)] px-3 py-2">
                  <div className="flex flex-wrap items-center gap-2">
                    <JobChip job={j} position={queuePosition.get(j.id)} />
                    <span className="font-medium">{j.label}</span>
                    {j.kind === "baseline" && (
                      <span className="rounded border border-[var(--border)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--dim)]">BASELINE PASS</span>
                    )}
                    <span
                      className="rounded border border-[var(--border)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--dim)]"
                      title={
                        j.runner_config_version === "legacy"
                          ? "Enqueued before the speedup: runs alone under the legacy parameters (single worker, concurrency 5)"
                          : "Fast runner: parallel queries with per-host rate caps and throttle backoff"
                      }
                    >
                      {j.runner_config_version === "legacy" ? "LEGACY RUNNER" : "FAST RUNNER"}
                    </span>
                    {j.throttle_retries > 0 && (
                      <span
                        className="rounded border border-[var(--accent-amber)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--accent-amber)]"
                        title="Queries the resolver rate-limited (HTTP 429 / rate-limit 503) that were retried with backoff and then succeeded or were re-queued. Retried-and-succeeded queries are harness pacing, not resolver errors — they never count toward the run's error rate."
                      >
                        {j.throttle_retries} THROTTLE RETR{j.throttle_retries === 1 ? "Y" : "IES"}
                      </span>
                    )}
                    <span className="ml-auto font-mono text-xs text-[var(--dim)]">
                      {j.status === "running"
                        ? `${fmtElapsed(j.started_at, nowMs)} elapsed`
                        : j.status === "queued"
                          ? `queued ${fmtTime(j.created_at)}`
                          : j.finished_at
                            ? fmtTime(j.finished_at)
                            : ""}
                    </span>
                    {j.status === "queued" && (
                      <button
                        type="button"
                        aria-label={`Cancel queued test for ${j.label}`}
                        onClick={() => cancelJobMut.mutate(j.id)}
                        className="rounded border border-[var(--border)] px-2 py-1 text-xs"
                      >
                        Cancel
                      </button>
                    )}
                  </div>
                  {j.status === "running" && (
                    <>
                      <div
                        className="mt-2 h-1.5 rounded-full bg-[var(--border)]"
                        role="img"
                        aria-label={`Progress: ${j.queries_done} of ${j.queries_total} queries`}
                      >
                        <div
                          className="h-1.5 rounded-full bg-[var(--accent)] transition-all"
                          style={{ width: `${j.queries_total > 0 ? Math.min(100, (j.queries_done / j.queries_total) * 100) : 0}%` }}
                        />
                      </div>
                      <p className="mt-1 font-mono text-xs text-[var(--dim)]">
                        {j.phase || "Starting"} · {j.queries_done}/{j.queries_total} queries
                      </p>
                    </>
                  )}
                  {j.status === "failed" && j.error && (
                    <p className="mt-1 text-sm text-[var(--accent-red)]">{j.error}</p>
                  )}
                  {j.status === "complete" && (
                    <p className="mt-1 font-mono text-xs text-[var(--dim)]">
                      {j.queries_total} queries — result saved to the leaderboard and history below
                    </p>
                  )}
                  {j.sample_set_id && <p className="mt-0.5 font-mono text-[10px] text-[var(--dim)]">samples {j.sample_set_id}</p>}
                </li>
              ))}
            </ul>
          )}
          <p className="mt-2 text-xs text-[var(--dim)]">
            Queued jobs can be cancelled before they start. A running job can't be cancelled — it finishes or fails
            on its own, usually within a minute or two. Two jobs run at once at most, and never two on the same
            provider network; jobs marked LEGACY RUNNER were enqueued before the speedup and still run alone
            under the old settings, so a pass never mixes methodologies. Failed jobs show the real reason (for
            example, an endpoint that needs HTTP/2 or fails its TLS handshake from this server) — never a fake
            zero score.
          </p>
        </section>

        {/* Leaderboard */}
        <section aria-label="Leaderboard" className="mt-8">
          <h2 className="text-2xl font-semibold">Leaderboard <span className="font-mono text-sm font-normal text-[var(--dim)]">latest run per provider · composite 0–100</span></h2>
          {leaderboard.length === 0 && (
            <p className="mt-4 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] px-3 py-6 text-center text-[var(--dim)]">
              {runsQ.isPending ? "Loading runs…" : "No runs yet."}
            </p>
          )}
          {GROUPS.map((g) => {
            const rows = leaderboard.filter((r) => groupOfRun(r) === g.key);
            if (rows.length === 0) return null;
            return (
              <div key={g.key} className="mt-5">
                <h3 className="text-lg font-semibold">{g.header}</h3>
                {renderLeaderboardTable(rows)}
              </div>
            );
          })}
          {leaderboard.some((r) => groupOfRun(r) === "custom") && (
            <div className="mt-5">
              <h3 className="text-lg font-semibold">Custom providers</h3>
              {renderLeaderboardTable(leaderboard.filter((r) => groupOfRun(r) === "custom"))}
            </div>
          )}
          <p className="mt-2 text-sm text-[var(--dim)]">
            The Unfiltered group gets no composite — those resolvers are reference baselines that exist to validate the test sets.
            Since the v3 overhaul each scope is ranked on its own track: Security-Only resolvers are scored on malware, NRD and
            DNSSEC only (their Privacy subscore is n/a), so a threats-only provider is never ranked against a privacy-track
            composite. Rows flagged “older sample set” were measured against a different snapshot than the active one
            {activeSetId ? <> (<span className="font-mono">{activeSetId}</span>)</> : null} — re-run for a like-for-like comparison.
          </p>
          <p className="mt-1 font-mono text-xs text-[var(--accent-amber)]">
            Differences under ~5 points are within measurement noise at current sample sizes.
          </p>
        </section>

        {/* Latency comparison chart */}
        <section aria-label="Latency comparison" className="mt-8">
          <h2 className="text-2xl font-semibold">Latency comparison <span className="font-mono text-sm font-normal text-[var(--dim)]">latest run per provider · cached median, fastest first · solid = median, faint = p95 · informational — 0 points</span></h2>
          {latencyRows.length === 0 ? (
            <p className="mt-4 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] px-3 py-6 text-center text-[var(--dim)]">
              No reliable latency measurements yet — run a test to populate the chart.
            </p>
          ) : (
            <div className="mt-4 space-y-3 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
              {latencyRows.map((r) => (
                <div key={r.id}>
                  <div className="flex flex-wrap items-baseline justify-between gap-x-3 gap-y-0.5">
                    <span className="text-sm font-medium">
                      {r.label}
                      {r.latency_warm_median_ms !== null && (
                        <span className="ml-2 font-mono text-[11px] font-normal text-[var(--dim)]">warm repeat {r.latency_warm_median_ms} ms</span>
                      )}
                      {r.latency_pop && (
                        <span className="ml-2 font-mono text-[11px] font-normal text-[var(--dim)]">from {r.latency_pop}</span>
                      )}
                    </span>
                    <span className="font-mono text-xs">
                      {r.latency_median_ms} ms <span className="text-[var(--dim)]">median · p95 {r.latency_p95_ms ?? "—"} ms</span>{" "}
                      <LatencyBandChip ms={r.latency_median_ms} />
                    </span>
                  </div>
                  <div
                    className="relative mt-1 h-3 rounded bg-[var(--border)]"
                    role="img"
                    aria-label={`${r.label}: cached latency median ${r.latency_median_ms} ms, p95 ${r.latency_p95_ms ?? "not measured"} ms${r.latency_warm_median_ms !== null ? `, warm repeat median ${r.latency_warm_median_ms} ms` : ""}`}
                  >
                    <div
                      className="absolute inset-y-0 left-0 rounded"
                      style={{ width: `${(((r.latency_p95_ms ?? r.latency_median_ms ?? 0) / latencyScale) * 100).toFixed(1)}%`, background: "var(--accent)", opacity: 0.22 }}
                    />
                    <div
                      className="absolute inset-y-0 left-0 rounded"
                      style={{ width: `${(((r.latency_median_ms ?? 0) / latencyScale) * 100).toFixed(1)}%`, background: "var(--accent)" }}
                    />
                  </div>
                </div>
              ))}
            </div>
          )}
          {latencyExcluded.length > 0 && (
            <p className="mt-2 font-mono text-xs text-[var(--dim)]">
              Excluded (latency unreliable or not measured): {latencyExcluded.map((r) => r.label).join(" · ")}
            </p>
          )}
          <p className="mt-1 text-sm text-[var(--dim)]">
            Measured from this server at run time — comparable across providers and runs, but never your home latency. The warm-repeat
            median re-asks the same 8 popular names immediately after the cached round, isolating the resolver&apos;s cache-hit path.
          </p>
        </section>

        {/* Sample set viewer */}
        <section aria-label="Sample set viewer" className="mt-8">
          <div className="flex flex-wrap items-center gap-3">
            <h2 className="text-2xl font-semibold">Sample sets <span className="font-mono text-sm font-normal text-[var(--dim)]">the actual domains every run is measured against</span></h2>
            <button
              type="button"
              aria-expanded={samplesOpen}
              onClick={() => setSamplesOpen((o) => !o)}
              className="rounded-md border border-[var(--border)] bg-[var(--surface)] px-3 py-1.5 text-sm font-medium"
            >
              {samplesOpen ? "Hide domains" : "Inspect domains"}
            </button>
          </div>
          {samplesOpen && (
            <div className="mt-4 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
              {sampleDomainsQ.isPending && <p className="text-sm text-[var(--dim)]">Loading the current snapshot…</p>}
              {sampleDomainsQ.isError && (
                <p className="text-sm text-[var(--accent-red)]" role="alert">
                  Couldn&apos;t load the sample domains: {sampleDomainsQ.error instanceof Error ? sampleDomainsQ.error.message : "unknown error"}
                </p>
              )}
              {sampleDomainsQ.data && (
                <>
                  <p className="font-mono text-xs text-[var(--dim)]">
                    Snapshot <span className="text-[var(--text)]">{sampleDomainsQ.data.sample_set_id || "—"}</span> — read-only. Every domain was
                    validated against both unfiltered controls (Cloudflare + Google) at build time; the tag on each domain is the feed it came from.
                  </p>
                  <div className="mt-4 space-y-5">
                    {sampleDomainsQ.data.categories.map((c) => {
                      const shown = sampleShowAll ? c.domains : c.domains.slice(0, 50);
                      return (
                        <div key={c.category}>
                          <h3 className="text-sm font-semibold">
                            {SAMPLE_CAT_LABELS[c.category] ?? c.category}{" "}
                            <span className="font-mono text-xs font-normal text-[var(--dim)]">{c.domains.length} domains</span>
                          </h3>
                          {c.domains.length === 0 ? (
                            <p className="mt-1 text-sm text-[var(--dim)]">No domains in this category in the current snapshot.</p>
                          ) : (
                            <ul className="mt-2 flex flex-wrap gap-1">
                              {shown.map((d) => (
                                <li key={d.domain} className="rounded border border-[var(--border)] bg-[var(--bg)] px-1.5 py-0.5 font-mono text-[11px]">
                                  {d.domain}
                                  {d.source && <span className="ml-1 text-[9px] text-[var(--dim)]" title={`Source feed: ${d.source}`}>{sourceLabel(d.source)}</span>}
                                </li>
                              ))}
                            </ul>
                          )}
                          {!sampleShowAll && c.domains.length > 50 && (
                            <p className="mt-1 font-mono text-[11px] text-[var(--dim)]">…and {c.domains.length - 50} more</p>
                          )}
                        </div>
                      );
                    })}
                  </div>
                  {sampleDomainsQ.data.categories.some((c) => c.domains.length > 50) && (
                    <button
                      type="button"
                      onClick={() => setSampleShowAll((v) => !v)}
                      className="mt-4 rounded-md border border-[var(--border)] px-3 py-1.5 text-sm font-medium"
                    >
                      {sampleShowAll ? "Show first 50 per category" : "Show all domains"}
                    </button>
                  )}
                </>
              )}
            </div>
          )}
        </section>

        {/* Methodology */}
        <section aria-label="Scoring methodology" className="mt-8 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
          <h2 className="text-xl font-semibold">Scoring methodology — v3, the exact formulas</h2>
          <div className="mt-2 max-w-4xl space-y-2 text-sm text-[var(--dim)]">
            <p className="font-mono text-xs text-[var(--text)]">
              Privacy track = clamp( 35×malware + 25×ads + 25×trackers + 5×NRD + DNSSEC − Overblock − Errors, 0, 100 )<br />
              Threats track = clamp( 75×malware + 15×NRD + DNSSEC − Overblock − Errors, 0, 100 )
            </p>
            <ul className="list-disc space-y-1 pl-5">
              <li><strong className="text-[var(--text)]">Two tracks:</strong> All-in-One, Ads &amp; Trackers and Family endpoints use the Privacy track; Security-Only endpoints use the Threats track and are never scored on ads/trackers — their Privacy subscore reads “n/a — threats-only scope”. The Unfiltered group gets no composite. Pre-v3 runs keep their stored v2/v1 scores (badged) and are superseded by the first v3 run per provider.</li>
              <li><strong className="text-[var(--text)]">Sub-scores (descriptive):</strong> Security /50 = 30×malware + 10×NRD + DNSSEC · Privacy /40 = 20×ads + 20×trackers. Latency is <strong className="text-[var(--text)]">informational only — 0 points</strong> in v3: still measured in the dedicated phase and displayed with its reliability flag, never scored.</li>
              <li><strong className="text-[var(--text)]">Latency — three numbers, not one (methodology change, Dec 4, 2026):</strong> the connection / cached / uncached split follows the model used by <a className="underline" href="https://dnsrobot.net/dns-speed-test" target="_blank" rel="noreferrer">DNS Robot's speed test</a>, adapted to this server-side runner. <strong className="text-[var(--text)]">Connection setup</strong> is timed once on a fresh connection (connection establishment + the first real lookup) and is never averaged into the lookup numbers. <strong className="text-[var(--text)]">Cached lookup</strong> is the headline: 8 popular names (google.com, youtube.com, facebook.com, amazon.com, netflix.com, wikipedia.org, github.com, cloudflare.com) on the warm connection — the median is what the leaderboard shows, with p90 reported as “9 in 10 answered within” and a distance-band label (≤75 ms Fast · ≤200 ms Fair · &gt;200 ms Slow, label only). <strong className="text-[var(--text)]">Warm repeat</strong> (added Dec 4, 2026, an idea from the DNS.ULTIMATE benchmark panel) immediately re-asks the same 8 names once more: the resolver was definitely just asked them, so that round's median isolates the pure cache-hit path, and its delta against the cached median shows how much of the cached number was first-ask cost. <strong className="text-[var(--text)]">Uncached lookup</strong> times 6 random nonexistent labels — a fresh label per probe, never repeated across probes or runs — under large neutral zones (ietf.org, w3.org, mozilla.org, apache.org, kernel.org, debian.org); NXDOMAIN is the expected answer and timing it forces the recursive path. All 23 probes run sequentially under the latency quiet lock and carry an EDNS NSID option (RFC 5001): when a resolver answers with its server id, it's shown as “answered from …”. A probe unanswered within the timeout is a <strong className="text-[var(--text)]">failure</strong> — counted on the run, never interpolated; medians come from answered probes only, and if fewer than half the cached probes answer, the whole latency result is marked unreliable. Runs before this change measured a single warm-connection median plus an NRD-based cold-cache mix; their stored cached median is the same field, so history stays comparable, and their connect/p90/PoP/warm-repeat fields are simply empty.</li>
              <li><strong className="text-[var(--text)]">DNSSEC (0/5/10):</strong> full pass — all valid signed domains resolve AND all invalid ones (dnssec-failed.org, bad-dnssec.wb.sidnlabs.nl, sigfail.verteiltesysteme.net) return SERVFAIL — is 10 pts; one invalid domain slipping through with no valid domain broken is a partial 5; anything else 0. Queries use CD=0, DO=1.</li>
              <li><strong className="text-[var(--text)]">Overblocking:</strong> −5.0 per blocked Tier-1 “should resolve” domain, −1.5 per Tier-2, capped at −30 — and blocking <strong className="text-[var(--text)]">4 or more Tier-1 core services withholds the composite entirely</strong> (“High overblock”). SERVFAIL/timeouts on should-resolve domains are recorded as resolution failures, never silently dropped.</li>
              <li><strong className="text-[var(--text)]">Error penalty:</strong> scored-suite error rate ≤ 2% → 0; 2–15% → −10×(rate−0.02)/0.13 and a Degraded badge; &gt; 15% → score withheld, run marked Unreliable. CNAME-cloaking and AAAA spot-check errors never count toward this rate.</li>
              <li><strong className="text-[var(--text)]">Minimum denominators (v3):</strong> Privacy track — ads ≥ 50, trackers ≥ 50, malware ≥ 100; Threats track — malware ≥ 100; NRD ≥ 30 and overblock ≥ 30 are secondary minimums. A core category below minimum → no composite (“Incomplete”); only a secondary category missing → renormalized over the available weight, badged “Partial”.</li>
              <li><strong className="text-[var(--text)]">Bands:</strong> 85–100 Excellent · 70–84 Strong · 55–69 Moderate · 40–54 Limited · 0–39 Minimal. The full 100 is attainable in both tracks, so the bands mean something again. Category rates in run detail carry Wilson 95% confidence intervals — gaps under ~5 points are within noise. A letter grade is derived from the composite for display only (A+ ≥90 · A ≥82 · B+ ≥74 · B ≥66 · C ≥55 · D ≥40 · F &lt;40), and run stats show two more derived displays — Reliability = 100 × (1 − error rate) and Safe Accuracy = the share of should-resolve (overblock) domains that resolved — neither changes the score.</li>
              <li><strong className="text-[var(--text)]">Blocked means (ordered):</strong> EDE 18 → error (overrides everything); EDE 15/16/17 → blocked; SERVFAIL/timeout/HTTP 429/5xx → error; NXDOMAIN, NODATA, or a sinkhole answer (0.0.0.0 / 127.0.0.1 / ::, OpenDNS guide range) → blocked; REFUSED → blocked only while the random-subdomain canary is alive. The canary queries a fresh random label under example.com (a non-wildcard zone): <strong className="text-[var(--text)]">any non-REFUSED DNS response — NOERROR or NXDOMAIN — proves the resolver is serving us</strong> (a random label legitimately NXDOMAINs with no A record; requiring an A record would misclassify genuine policy REFUSEDs as errors). REFUSED is an error only when the canary itself is REFUSED or unreachable. Every detail row logs the raw RCODE, EDE codes, answer IPs, and — for REFUSED rows — the canary's actual rcode.</li>
              <li><strong className="text-[var(--text)]">Sample sets are immutable snapshots:</strong> every run and queue job pins its sample_set_id; a refresh creates a new snapshot instead of mutating the old one, and a baseline pass stamps one shared ID on all its jobs. Large feeds (malware, NRD) are <strong className="text-[var(--text)]">streamed with a ~4MB cap and reservoir-sampled</strong> across the streamed feed rather than taken from the head of the file, and dual-control validation during refresh is capped at concurrency 6 to avoid proxy CONNECT timeouts. Each validated malware/NRD domain records its source feed; run detail breaks the malware rate down by source feed so corpus composition can be investigated without touching scoring.</li>
              <li><strong className="text-[var(--text)]">Runner (fast config):</strong> up to two queue workers at once — never two jobs on the same provider network — with per-run query pacing (12 concurrent / 40 QPS for most networks, 8 / 25 QPS plus a 3-second cooldown for Control D's 18 endpoints). Precision suites (overblocking, CNAME, DNSSEC, AAAA) run first at low concurrency; the four bulk suites are shuffled into one pool. Rate limiting (HTTP 429 / rate-limit 503) is treated as a harness pacing fault: retried with backoff, tracked separately, and never counted as a resolver error — only failures that survive every retry feed the error rate above. A run that still ends with &gt;5% unrecovered rate-limit responses is aborted unscored (THROTTLED_ABORT) and re-queued once at reduced speed. Latency probes run under a quiet lock that pauses the other worker's dispatches. Jobs enqueued before the fast runner deployed are badged LEGACY RUNNER and still execute alone under the old parameters — a pass never mixes the two.</li>
            </ul>
          </div>
        </section>

        {/* Headline finding */}
        <section aria-label="Headline finding on newly registered domains" className="mt-6 rounded-[var(--radius)] border border-[var(--accent-amber)] bg-[var(--surface)] p-4">
          <h2 className="text-lg font-semibold">The NRD gap: no free public resolver meaningfully blocks newly registered domains</h2>
          <p className="mt-1 max-w-4xl text-sm text-[var(--dim)]">
            In the Dec 3, 2026 baseline, the best score against domains registered in the last 7 days was{" "}
            <strong className="text-[var(--text)]">3% — 1 of 33</strong> (Cloudflare Family and OpenDNS). Even HaGeZi Ultimate scored 0%:
            HaGeZi's NRD list is a <em>separate</em> add-on list, not part of the Multi tiers. Real NRD blocking exists only as an account
            feature — Control D's paid New Domains filter, NextDNS's NRD toggle — or self-hosted, by adding the HaGeZi NRD list to your
            own resolver alongside a Multi tier (that's what the HaGeZi TIF endpoint partially covers). Watch the “Newly registered”
            column in your own runs to see if that changes.
          </p>
        </section>

        {/* Provider groups */}
        {GROUPS.map((g) => {
          const groupProviders = providers.filter((p) => p.group === g.key);
          return (
          <section key={g.key} aria-label={g.header} className="mt-10">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-2xl font-semibold">{g.header}</h2>
              <button
                type="button"
                aria-label={`Run all tests in ${g.header}`}
                disabled={groupProviders.length === 0}
                onClick={() => void enqueue(groupProviders.map((p) => ({ providerKey: p.key })))}
                className="rounded-md border border-[var(--border)] px-3 py-1.5 text-sm disabled:opacity-40"
              >
                Run group ({groupProviders.length})
              </button>
            </div>
            {g.key === "privacy" && (
              <p className="mt-1 max-w-3xl text-sm text-[var(--dim)]">
                HaGeZi's tiers lead the group — the same lists you'd load into AdGuard Home or Pi-hole, served by Control D
                so each tier can be measured head-to-head — followed by Control D's other hosted community lists (OISD,
                StevenBlack, 1Hosts, AdGuard Filter) and the filtering services. Escalation buys more ads/trackers
                coverage; watch whether malware moves at all — in the baseline it barely did. Family entries keep their
                Family scope badge inside the group.
              </p>
            )}
            {g.key === "threats" && (
              <p className="mt-1 max-w-3xl text-sm text-[var(--dim)]">
                Threat feeds only — malware, phishing and newly-registered-domain blocking, with no ad or tracker
                filtering. Judge these on the Security sub-score; their Privacy sub-score is ~0 by design.
              </p>
            )}
            {g.key === "unfiltered" && (
              <p className="mt-1 max-w-3xl text-sm text-[var(--dim)]">
                No blocking at all — these are the reference baselines that validate the test sets, so they get no
                composite score. They should block ~0% everywhere; if one starts blocking, the test set — not the
                filtering providers — has a problem.
              </p>
            )}
            <div className="mt-4 grid gap-4 lg:grid-cols-2">
              {groupProviders.map(renderProviderCard)}
            </div>
          </section>
          );
        })}

        {/* Custom provider */}
        <section aria-label="Custom DNS provider" className="mt-10 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
          <h2 className="text-xl font-semibold">Test a custom provider</h2>
          <p className="mt-1 text-sm text-[var(--dim)]">
            Any DNS-over-HTTPS endpoint (https only) — your NextDNS or Control D profile URL, a self-hosted resolver, anything.
            It's validated with a control query for example.com first, then run through the identical suite and scored the same way.
          </p>
          <div className="mt-4 grid gap-3 sm:grid-cols-[1fr_2fr_auto_auto]">
            <div>
              <label htmlFor="cp-label" className="text-sm text-[var(--dim)]">Label</label>
              <input
                id="cp-label"
                {...FIELDS.saveCustomProvider.label}
                value={cpLabel}
                onChange={(e) => setCpLabel(e.target.value)}
                placeholder="My NextDNS profile"
                className="mt-1 w-full rounded-md border border-[var(--border)] bg-[var(--bg)] px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label htmlFor="cp-url" className="text-sm text-[var(--dim)]">DoH URL</label>
              <input
                id="cp-url"
                {...FIELDS.saveCustomProvider.dohUrl}
                value={cpUrl}
                onChange={(e) => setCpUrl(e.target.value)}
                placeholder="https://dns.nextdns.io/abc123"
                className="mt-1 w-full rounded-md border border-[var(--border)] bg-[var(--bg)] px-3 py-2 font-mono text-sm"
              />
            </div>
            <div className="flex items-end">
              <button
                type="button"
                aria-label="Validate custom provider"
                disabled={!cpUrl.trim() || validateMut.isPending}
                onClick={() => { setCpMessage(null); validateMut.mutate(cpUrl.trim()); }}
                className="w-full rounded-md border border-[var(--border)] px-3 py-2 text-sm disabled:opacity-40"
              >
                {validateMut.isPending ? "Validating…" : "Validate"}
              </button>
            </div>
            <div className="flex items-end">
              <button
                type="button"
                aria-label="Save and test custom provider"
                disabled={!cpUrl.trim() || !cpLabel.trim() || saveCustomMut.isPending}
                onClick={() => {
                  saveCustomMut.mutate(undefined, {
                    onSuccess: () => { void enqueue([{ dohUrl: cpUrl.trim(), label: cpLabel.trim() }]); },
                  });
                }}
                className="w-full rounded-md bg-[var(--accent)] px-3 py-2 text-sm font-semibold text-black disabled:opacity-40"
              >
                Save &amp; test
              </button>
            </div>
          </div>
          {cpMessage && <p className="mt-2 font-mono text-xs text-[var(--dim)]" role="status">{cpMessage}</p>}

          {(customsQ.data?.providers ?? []).length > 0 && (
            <div className="mt-5 grid gap-4 lg:grid-cols-2">
              {(customsQ.data?.providers ?? []).map((c) => {
                const run = latestByKey.get(`custom:${c.doh_url}`);
                const job = jobByKey.get(`custom:${c.doh_url}`);
                return (
                  <article key={c.id} className="rounded-[var(--radius)] border border-[var(--border)] bg-[var(--bg)] p-4">
                    <div className="flex items-start justify-between gap-3">
                      <div className="min-w-0">
                        <h3 className="text-base font-semibold">{c.label}</h3>
                        <p className="mt-1 break-all font-mono text-xs text-[var(--dim)]">{c.doh_url}</p>
                      </div>
                      <div className="flex shrink-0 gap-2">
                        <button
                          type="button"
                          aria-label={`Run test for ${c.label}`}
                          disabled={!!job}
                          onClick={() => void enqueue([{ dohUrl: c.doh_url, label: c.label }])}
                          className="rounded-md bg-[var(--accent)] px-3 py-1.5 text-sm font-semibold text-black disabled:opacity-40"
                        >
                          {job ? (job.status === "running" ? "Running…" : "Queued…") : "Run test"}
                        </button>
                        <button
                          type="button"
                          aria-label={`Delete custom provider ${c.label}`}
                          onClick={() => deleteCustomMut.mutate(c.id)}
                          className="rounded-md border border-[var(--border)] px-3 py-1.5 text-sm"
                        >
                          Delete
                        </button>
                      </div>
                    </div>
                    {job && (
                      <p className="mt-2 font-mono text-xs text-[var(--accent-amber)]" role="status">
                        {job.status === "running"
                          ? `Running now — ${job.phase || "starting"} · ${job.queries_done}/${job.queries_total} queries · ${fmtElapsed(job.started_at, nowMs)} elapsed`
                          : `Queued — #${queuePosition.get(job.id) ?? "—"} in line · watch the Test queue above`}
                      </p>
                    )}
                    {run ? renderRunStats(run) : <p className="mt-2 text-sm text-[var(--dim)]">No run yet.</p>}
                  </article>
                );
              })}
            </div>
          )}
        </section>

        {/* Custom domains */}
        <section aria-label="Your own test domains" className="mt-6 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
          <h2 className="text-xl font-semibold">Your own test domains</h2>
          <p className="mt-1 text-sm text-[var(--dim)]">
            Paste up to 50 domains (one per line, or comma-separated). They're control-validated the same way, then included as an
            extra “Your domains” score in every run you start while they're in the box. They never enter the composite score.
          </p>
          <label htmlFor="custom-domains" className="sr-only">Custom test domains</label>
          <textarea
            id="custom-domains"
            value={customText}
            onChange={(e) => setCustomText(e.target.value)}
            rows={4}
            placeholder={"example-ad-domain.com\ntracker.example.net"}
            className="mt-3 w-full rounded-md border border-[var(--border)] bg-[var(--bg)] px-3 py-2 font-mono text-sm"
          />
          <p className="mt-1 font-mono text-xs text-[var(--dim)]">{customDomains.length} valid-looking domain{customDomains.length === 1 ? "" : "s"} ready</p>
        </section>

        {/* History + compare */}
        <section aria-label="Run history" className="mt-10">
          <h2 className="text-2xl font-semibold">Run history</h2>
          <p className="mt-1 text-sm text-[var(--dim)]">
            Tick up to four runs to compare them side by side, or exactly two to get a per-domain diff. Every run pins its sample-set ID —
            comparisons across different sample sets are flagged, because the denominators changed. The Dec 3, 2026 rows are legacy
            methodology-v1 imports (no DNSSEC or overblocking data); v2-scored runs are badged too. Stored scores are never rewritten —
            a fresh v3 run supersedes older ones on the leaderboard.
          </p>

          {compareRuns.length > 1 && (
            <div className="mt-4 overflow-x-auto rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
              <h3 className="text-base font-semibold">Comparison</h3>
              {compareSampleMismatch && (
                <p className="mt-2 rounded-md border border-[var(--accent-amber)] px-3 py-2 text-sm text-[var(--accent-amber)]" role="alert">
                  Warning: these runs used different sample sets ({compareRuns.map((r) => r.sample_set_id || "—").join(" vs ")}). Percentages are not directly comparable — re-run on a shared set for a fair comparison.
                </p>
              )}
              <table className="mt-3 w-full min-w-[540px] text-sm">
                <thead>
                  <tr className="text-left text-[var(--dim)]">
                    <th className="py-1 pr-3 font-medium">Measure</th>
                    {compareRuns.map((r) => (
                      <th key={r.id} className="py-1 pr-3 font-medium">
                        {r.label}
                        <span className="block font-mono text-[10px] font-normal uppercase tracking-wide text-[var(--accent-amber)]">{groupHeader(groupOfRun(r))}</span>
                        <span className="block font-mono text-xs font-normal">{fmtTime(r.created_at)}{r.is_baseline ? " · baseline" : ""}</span>
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="font-mono text-xs">
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">Composite score</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.score !== null ? `${r.score} (${r.band ?? ""})` : scoreLabel(r)}</td>)}
                  </tr>
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">Latency — cached median</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.latency_median_ms !== null ? `${r.latency_median_ms} ms (${latencyBand(r.latency_median_ms)?.label ?? ""})` : "—"}</td>)}
                  </tr>
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">Latency — connection setup</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.latency_connect_ms !== null ? `${r.latency_connect_ms} ms` : "—"}</td>)}
                  </tr>
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">Latency — uncached median</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.latency_uncached_median_ms !== null ? `${r.latency_uncached_median_ms} ms` : "—"}</td>)}
                  </tr>
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">Latency — 9 in 10 within (p90)</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.latency_p90_ms !== null ? `${r.latency_p90_ms} ms` : "—"}</td>)}
                  </tr>
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">Answered from (NSID)</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.latency_pop ?? "—"}</td>)}
                  </tr>
                  {CATEGORIES.map((c) => (
                    <tr key={c.key} className="border-t border-[var(--border)]">
                      <td className="py-2 pr-3 font-sans text-sm">{c.label}</td>
                      {compareRuns.map((r) => {
                        const s = catScore(r, c.key);
                        const p = pct(s.blocked, s.tested);
                        return <td key={r.id} className="py-2 pr-3">{p === null ? "—" : `${p}% (${s.blocked}/${s.tested})`}</td>;
                      })}
                    </tr>
                  ))}
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">Overblocked (T1/T2)</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.tier1_blocked}/{r.tier1_tested} · {r.tier2_blocked}/{r.tier2_tested}</td>)}
                  </tr>
                  <tr className="border-t border-[var(--border)]">
                    <td className="py-2 pr-3 font-sans text-sm">DNSSEC</td>
                    {compareRuns.map((r) => <td key={r.id} className="py-2 pr-3">{r.dnssec_pass === null ? "—" : r.dnssec_pass ? "PASS" : "FAIL"}</td>)}
                  </tr>
                </tbody>
              </table>
              {compareRuns.length === 2 && (
                <button
                  type="button"
                  aria-label="Show per-domain diff for the two selected runs"
                  onClick={() => setDiffPair([compareRuns[0]?.id ?? 0, compareRuns[1]?.id ?? 0])}
                  className="mt-3 rounded-md border border-[var(--border)] px-3 py-1.5 text-sm"
                >
                  Per-domain diff (A = {compareRuns[0]?.label}, B = {compareRuns[1]?.label})
                </button>
              )}
            </div>
          )}

          {diffPair !== null && (
            <div className="mt-4 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
              <div className="flex items-center justify-between gap-3">
                <h3 className="text-base font-semibold">Per-domain diff</h3>
                <button type="button" aria-label="Close per-domain diff" onClick={() => setDiffPair(null)} className="rounded border border-[var(--border)] px-2 py-1 text-xs">Close</button>
              </div>
              {diffQ.isPending && <p className="mt-2 text-sm text-[var(--dim)]">Loading…</p>}
              {diffQ.data?.sample_mismatch && (
                <p className="mt-2 rounded-md border border-[var(--accent-amber)] px-3 py-2 text-sm text-[var(--accent-amber)]" role="alert">
                  Different sample sets ({diffQ.data.sample_a} vs {diffQ.data.sample_b}) — domains present in only one set appear as one-sided blocks.
                </p>
              )}
              {diffQ.data && (
                <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                  {diffQ.data.categories.filter((c) => c.only_a.length > 0 || c.only_b.length > 0).map((c) => (
                    <div key={c.category}>
                      <h4 className="font-mono text-xs uppercase tracking-wide text-[var(--dim)]">{DETAIL_LABELS[c.category] ?? c.category} · both blocked {c.both_blocked} · both allowed {c.both_allowed}</h4>
                      {c.only_a.length > 0 && (
                        <>
                          <p className="mt-1 font-mono text-xs text-[var(--accent)]">Blocked by A only</p>
                          <ul className="font-mono text-xs">{c.only_a.map((d) => <li key={d} className="break-all">{d}</li>)}</ul>
                        </>
                      )}
                      {c.only_b.length > 0 && (
                        <>
                          <p className="mt-1 font-mono text-xs text-[var(--accent-amber)]">Blocked by B only</p>
                          <ul className="font-mono text-xs">{c.only_b.map((d) => <li key={d} className="break-all">{d}</li>)}</ul>
                        </>
                      )}
                    </div>
                  ))}
                  {diffQ.data.categories.every((c) => c.only_a.length === 0 && c.only_b.length === 0) && (
                    <p className="text-sm text-[var(--dim)]">No per-domain differences — the two runs blocked exactly the same domains.</p>
                  )}
                </div>
              )}
            </div>
          )}

          <div className="mt-4 overflow-x-auto rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)]">
            <table className="w-full min-w-[860px] text-sm">
              <thead>
                <tr className="text-left text-[var(--dim)]">
                  <th className="relative px-3 py-2 font-medium"><span className="sr-only">Compare</span></th>
                  <th className="px-3 py-2 font-medium">Provider</th>
                  <th className="px-3 py-2 font-medium">Score</th>
                  <th className="px-3 py-2 font-medium">When</th>
                  <th className="px-3 py-2 font-medium">Latency</th>
                  {CATEGORIES.map((c) => <th key={c.key} className="px-3 py-2 font-medium">{c.label}</th>)}
                  <th className="relative px-3 py-2 font-medium"><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {historyGroups.map((g) => (
                  <Fragment key={g.key}>
                    <tr className="border-t border-[var(--border)] bg-[var(--bg)]">
                      <td colSpan={10} className="px-3 py-2 font-mono text-xs font-semibold uppercase tracking-wide text-[var(--accent-amber)]">{g.header}</td>
                    </tr>
                    {g.rows.map((r) => {
                      const checked = compareIds.includes(r.id);
                      const job = jobByKey.get(r.provider_key);
                      return (
                        <tr key={r.id} className="border-t border-[var(--border)] align-top">
                      <td className="px-3 py-2">
                        <input
                          type="checkbox"
                          aria-label={`Compare run of ${r.label} from ${fmtTime(r.created_at)}`}
                          checked={checked}
                          onChange={(e) => {
                            setCompareIds((prev) => {
                              if (e.target.checked) return [...prev.slice(-3), r.id];
                              return prev.filter((id) => id !== r.id);
                            });
                          }}
                          className="h-5 w-5 accent-[var(--accent)]"
                        />
                      </td>
                      <td className="px-3 py-2">
                        <span className="font-medium">{r.label}</span>
                        {job && (
                          <span className="ml-2 align-middle">
                            <JobChip job={job} position={queuePosition.get(job.id)} />
                          </span>
                        )}
                        <span className="mt-1 block"><StatusBadges run={r} /></span>
                      </td>
                      <td className="px-3 py-2"><ScoreBadge run={r} /></td>
                      <td className="px-3 py-2 font-mono text-xs">{fmtTime(r.created_at)}</td>
                      <td className="px-3 py-2 font-mono text-xs">
                        {r.latency_median_ms !== null ? (
                          <>
                            {r.latency_median_ms} ms <LatencyBandChip ms={r.latency_median_ms} />
                            {r.latency_uncached_median_ms !== null && <span className="block text-[var(--dim)]">uncached {r.latency_uncached_median_ms} ms</span>}
                            {r.latency_pop && <span className="block text-[var(--dim)]">from {r.latency_pop}</span>}
                          </>
                        ) : "—"}
                        {!!r.latency_unreliable && <span className="block text-[var(--accent-amber)]">unreliable</span>}
                      </td>
                      {CATEGORIES.map((c) => {
                        const s = catScore(r, c.key);
                        const p = pct(s.blocked, s.tested);
                        return (
                          <td key={c.key} className="px-3 py-2 font-mono text-xs">
                            {p === null ? "—" : `${p}%`} <span className="text-[var(--dim)]">{s.blocked}/{s.tested}</span>
                          </td>
                        );
                      })}
                      <td className="px-3 py-2">
                        <div className="flex gap-2">
                          <button
                            type="button"
                            aria-label={`View domain detail for ${r.label} run`}
                            onClick={() => setDetailRunId(detailRunId === r.id ? null : r.id)}
                            className="rounded border border-[var(--border)] px-2 py-1 text-xs"
                          >
                            Domains
                          </button>
                          <button
                            type="button"
                            aria-label={`Delete run of ${r.label} from ${fmtTime(r.created_at)}`}
                            onClick={() => deleteRunMut.mutate(r.id)}
                            className="rounded border border-[var(--border)] px-2 py-1 text-xs"
                          >
                            Delete
                          </button>
                        </div>
                      </td>
                        </tr>
                      );
                    })}
                  </Fragment>
                ))}
                {runs.length === 0 && (
                  <tr className="border-t border-[var(--border)]">
                    <td colSpan={10} className="px-3 py-6 text-center text-[var(--dim)]">
                      {runsQ.isPending ? "Loading runs…" : "No runs yet. Run a test above — results are saved here so you can compare across days."}
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {detailRunId !== null && (
            <div className="mt-4 rounded-[var(--radius)] border border-[var(--border)] bg-[var(--surface)] p-4">
              <h3 className="text-base font-semibold">
                Domain detail — {runs.find((r) => r.id === detailRunId)?.label ?? ""}
              </h3>
              {detailQ.isPending && <p className="mt-2 text-sm text-[var(--dim)]">Loading…</p>}
              {detailQ.data && detailQ.data.detail === null && (
                <p className="mt-2 text-sm text-[var(--dim)]">No per-domain detail stored for this run (baseline runs predate the tool).</p>
              )}
              {detailQ.data?.detail && (
                <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1">
                  {(Object.keys(detailQ.data.detail) as Array<keyof typeof detailQ.data.detail>).map((cat) => {
                    const entries = detailQ.data?.detail?.[cat] ?? [];
                    if (entries.length === 0 || cat === "dnssec" || cat === "aaaa") return null;
                    const tested = entries.filter((e) => e.status !== "error").length;
                    const blocked = entries.filter((e) => e.status === "blocked").length;
                    const p = pct(blocked, tested);
                    const ci = wilson(blocked, tested);
                    return (
                      <span key={cat} className="font-mono text-[11px] text-[var(--dim)]">
                        {DETAIL_LABELS[cat] ?? cat}: <span className="text-[var(--text)]">{p === null ? "—" : `${p}%`}</span> {ci ?? ""}
                      </span>
                    );
                  })}
                </div>
              )}
              {detailQ.data?.detail?.malware && detailQ.data.detail.malware.length > 0 && (() => {
                const entries = detailQ.data.detail.malware;
                const bySource = new Map<string, { blocked: number; tested: number; errors: number }>();
                for (const e of entries) {
                  const key = e.source ?? "__unknown";
                  const cur = bySource.get(key) ?? { blocked: 0, tested: 0, errors: 0 };
                  if (e.status === "error") cur.errors++;
                  else {
                    cur.tested++;
                    if (e.status === "blocked") cur.blocked++;
                  }
                  bySource.set(key, cur);
                }
                const rows = [...bySource.entries()].sort((a, b) => b[1].tested - a[1].tested);
                const hasProvenance = entries.some((e) => !!e.source);
                return (
                  <div className="mt-4 rounded-md border border-[var(--border)] bg-[var(--bg)] p-3">
                    <h4 className="text-sm font-semibold">Malware blocked-rate by source feed</h4>
                    <p className="mt-1 text-xs text-[var(--dim)]">
                      {hasProvenance
                        ? "Each validated malware domain remembers which feed it came from (reservoir-sampled across the whole feed, then dual-control validated). If one feed's domains block very differently from the others, the combined malware rate is a corpus-composition effect — not a scoring change. Display only; the composite always uses the combined rate."
                        : "This run predates per-source provenance, so its malware domains carry no feed tag. Refresh samples and re-run to get the breakdown — older runs are shown as a single unknown-source group."}
                    </p>
                    <div className="mt-2 overflow-x-auto">
                      <table className="w-full min-w-[520px] text-sm">
                        <thead>
                          <tr className="text-left text-[var(--dim)]">
                            <th className="py-1 pr-3 font-medium">Source feed</th>
                            <th className="py-1 pr-3 font-medium">Blocked</th>
                            <th className="py-1 pr-3 font-medium">Rate</th>
                            <th className="py-1 font-medium">95% CI</th>
                          </tr>
                        </thead>
                        <tbody>
                          {rows.map(([src, s]) => {
                            const p = pct(s.blocked, s.tested);
                            return (
                              <tr key={src} className="border-t border-[var(--border)]">
                                <td className="py-1.5 pr-3">{src === "__unknown" ? sourceLabel(undefined) : sourceLabel(src)} <span className="font-mono text-[10px] text-[var(--dim)]">{src === "__unknown" ? "" : src}</span></td>
                                <td className="py-1.5 pr-3 font-mono text-xs">{s.blocked}/{s.tested}{s.errors > 0 ? ` (+${s.errors} errors)` : ""}</td>
                                <td className="py-1.5 pr-3 font-mono text-xs">{p === null ? "—" : `${p}%`}</td>
                                <td className="py-1.5 font-mono text-xs text-[var(--dim)]">{wilson(s.blocked, s.tested) ?? "—"}</td>
                              </tr>
                            );
                          })}
                        </tbody>
                      </table>
                    </div>
                  </div>
                );
              })()}
              {detailQ.data?.detail && (
                <div className="mt-3 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
                  {(Object.keys(detailQ.data.detail) as Array<keyof typeof detailQ.data.detail>).map((cat) => {
                    const entries = detailQ.data?.detail?.[cat] ?? [];
                    if (entries.length === 0) return null;
                    return (
                      <div key={cat}>
                        <h4 className="font-mono text-xs uppercase tracking-wide text-[var(--dim)]">{DETAIL_LABELS[cat] ?? cat}</h4>
                        <ul className="mt-1 space-y-0.5 font-mono text-xs">
                          {entries.map((e) => (
                            <li key={e.domain} className="flex items-center justify-between gap-2">
                              <span className="break-all">
                                {e.domain}
                                {e.source && (cat === "malware" || cat === "nrd") && (
                                  <span className="ml-1 rounded border border-[var(--border)] px-1 py-px text-[9px] text-[var(--dim)]" title={`Source feed: ${e.source}`}>{e.source}</span>
                                )}
                                {e.rcode === 5 && e.canaryRcode !== undefined && (
                                  <span className="ml-1 text-[9px] text-[var(--dim)]" title="REFUSED disambiguation: canary rcode at test time. NOERROR (0) or NXDOMAIN (3) = canary alive, so REFUSED counts as blocked; REFUSED (5) or unreachable = error.">
                                    canary {rcodeName(e.canaryRcode)}
                                  </span>
                                )}
                              </span>
                              <span style={{ color: e.status === "blocked" ? "var(--accent)" : e.status === "error" ? "var(--accent-red)" : "var(--dim)" }}>
                                {e.status}
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </section>

        {/* Method notes */}
        <section aria-label="Method and sources" className="mt-10 border-t border-[var(--border)] pt-6">
          <h2 className="text-xl font-semibold">Method &amp; sources</h2>
          <ul className="mt-2 max-w-4xl list-disc space-y-1 pl-5 text-sm text-[var(--dim)]">
            <li>Ads ({sampleFor("ads")?.valid_domains ?? "—"} valid) and trackers ({sampleFor("trackers")?.valid_domains ?? "—"}) combine a curated set of persistent, well-known domains with two community test corpora — the <a className="underline" href="https://github.com/d3ward/toolz" target="_blank" rel="noreferrer">d3ward toolz</a> test hosts (ads + trackers) and <a className="underline" href="https://github.com/crazy-max/WindowsSpyBlocker" target="_blank" rel="noreferrer">WindowsSpyBlocker</a> telemetry hosts (trackers) — all reservoir-sampled from the hosts files and dual-control validated on every sample build, each domain tagged with its source. Use “Inspect domains” above to see exactly what's in the current snapshot.</li>
            <li>Malware/phishing ({sampleFor("malware")?.valid_domains ?? "—"} valid): reservoir-sampled (streamed, ~4MB cap per feed) live domains from <a className="underline" href="https://github.com/mitchellkrogza/Phishing.Database" target="_blank" rel="noreferrer">Phishing.Database ACTIVE</a>, <a className="underline" href="https://hole.cert.pl/domains/v2/" target="_blank" rel="noreferrer">CERT.PL</a>, <a className="underline" href="https://openphish.com/feed.txt" target="_blank" rel="noreferrer">OpenPhish</a>, and malware-distribution domains from the <a className="underline" href="https://github.com/blocklistproject/Lists" target="_blank" rel="noreferrer">Blocklist Project</a> malware list (which replaced the maltrail trails after maltrail removed its static trail files). Every validated domain records its source feed; run detail shows the malware blocked-rate broken down by source feed (plus the older phishing-feed vs malware/C2 split), each with a Wilson 95% confidence interval — so a corpus-composition difference (the Neon twin measured 59.5% on its reservoir corpus) can be checked feed-by-feed before anyone touches scoring. URLhaus/ThreatFox are not used — their exports now require an abuse.ch account key.</li>
            <li>Newly registered ({sampleFor("nrd")?.valid_domains ?? "—"} valid): a reservoir-sampled set from <a className="underline" href="https://github.com/hagezi/nrd" target="_blank" rel="noreferrer">HaGeZi's NRD list</a> (domains registered in the last 7 days), provenance-tagged as hagezi-nrd7.</li>
            <li>Overblocking: {sampleFor("overblock1")?.valid_domains ?? "—"} Tier-1 + {sampleFor("overblock2")?.valid_domains ?? "—"} Tier-2 legitimate domains that must resolve; CNAME-cloaking: {sampleFor("cname")?.valid_domains ?? "—"} brand subdomains verified at sample-build time to still CNAME to a known tracker target.</li>
            <li>Latency is measured in a dedicated phase after all blocking tests finish, in three parts (the connection / cached / uncached split from <a className="underline" href="https://dnsrobot.net/dns-speed-test" target="_blank" rel="noreferrer">DNS Robot's speed test</a>): 1 fresh-connection probe (connection setup + first lookup, reported separately), 8 cached lookups of popular names on the warm connection (median is the headline; min, p90 and p95 also shown), an immediate warm repeat of the same 8 names (the pure cache-hit path; its median is shown as “warm repeat” with the delta vs the cached median), and 6 uncached lookups of random nonexistent labels under large neutral zones (NXDOMAIN expected — the recursive path is what's being timed). All 23 probes are sequential, run under a quiet lock that pauses the other test worker, and carry an EDNS NSID option so a resolver can identify which of its servers answered (“answered from …”); most resolvers don't answer NSID, and that's normal. Blocking-test timings never feed latency. Unanswered probes count as failures on the run — never interpolated — and if fewer than half the cached probes answer, or the phase ran while sample sets were rebuilding, or the timings are wildly inconsistent, the latency result is flagged unreliable rather than presented as a clean number. All of it is measured from this server at run time and is informational only — it is never your home latency and it is worth 0 points.</li>
            <li>HaGeZi tiers are HaGeZi's own lists (<a className="underline" href="https://github.com/hagezi/dns-blocklists" target="_blank" rel="noreferrer">github.com/hagezi/dns-blocklists</a>) served by Control D's free hosted resolvers — the same lists you'd self-host, measured through their endpoints.</li>
            <li>Quad9 note: its DoH service requires HTTP/2 and rejects HTTP/1.1 requests (HTTP 505 / connection reset) — verified from this server with both wire-format POST and its dns-json API, so Quad9 runs here fail with that explanation instead of a fake zero. It has no baseline row for the same reason. DNS4EU likewise failed its TLS handshake from this server's network during verification; its runs are attempted live every time and report the real error if it stays unreachable.</li>
            <li>Mullvad DNS is not listed: it was discontinued on November 2, 2026.</li>
          </ul>
        </section>
      </main>
    </div>
  );
}
