import { useMemo, useRef, useState } from "react";
import { useQueryClient } from "@tanstack/react-query";
import type { Run } from "../../../shared/types";
import {
  runCurrentDnsProbe,
  probeRunToLocalRun,
  type CurrentDnsProbeRun,
  type ProbeCategory,
} from "../../../shared/currentDnsProbe";
import { api } from "../api";
import { saveLocalRun } from "../browserRunner";

const CATEGORY_LABELS: Record<ProbeCategory, string> = {
  ads: "Ads",
  trackers: "Trackers",
  malware: "Malware / phishing",
  nrd: "Newly registered",
  overblock1: "Known-good (tier 1)",
  overblock2: "Known-good (tier 2)",
};

type Phase = "disclosure" | "running" | "done" | "error";

export function CurrentDnsProbeModal({
  leaderboard,
  onClose,
}: {
  leaderboard: Run[];
  onClose: () => void;
}) {
  const queryClient = useQueryClient();
  const [phase, setPhase] = useState<Phase>("disclosure");
  const [progress, setProgress] = useState<{ done: number; total: number }>({ done: 0, total: 0 });
  const [result, setResult] = useState<CurrentDnsProbeRun | null>(null);
  const [sampleSource, setSampleSource] = useState<string>("");
  const [error, setError] = useState<string | null>(null);
  const runningRef = useRef(false);

  const comparison = useMemo(() => {
    const scores = leaderboard
      .filter((r) => r.provider_key !== "custom:my-current-dns" && r.score !== null)
      .map((r) => r.score as number)
      .sort((a, b) => a - b);
    if (scores.length === 0) return null;
    const median = scores[Math.floor(scores.length / 2)] as number;
    const top = scores[scores.length - 1] as number;
    return { median, top, count: scores.length };
  }, [leaderboard]);

  async function start() {
    if (runningRef.current) return;
    runningRef.current = true;
    setPhase("running");
    setError(null);
    setProgress({ done: 0, total: 0 });
    try {
      const domains = await api.getSampleDomains({});
      setSampleSource(
        domains.sample_set_id === "browser-live"
          ? "curated fallback set (real sample domains arrive with the next daily snapshot)"
          : `daily snapshot sample set ${domains.sample_set_id}`,
      );
      const run = await runCurrentDnsProbe(domains.categories, {
        onProgress: (done, total) => setProgress({ done, total }),
      });
      setResult(run);
      setPhase("done");
      if (run.status === "scored") {
        const built = probeRunToLocalRun(run, domains.sample_set_id);
        if (built) {
          saveLocalRun(built.run, built.detail);
          void queryClient.invalidateQueries({ queryKey: ["runs"] });
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setPhase("error");
    } finally {
      runningRef.current = false;
    }
  }

  const scored = result?.scored;

  return (
    <div className="modal-backdrop" role="presentation" onClick={phase === "running" ? undefined : onClose}>
      <div
        className="modal-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Test my current DNS"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="modal-header">
          <div className="modal-header-row">
            <div className="modal-title-group">
              <h2 className="modal-title">Test my current DNS</h2>
              <span className="brand-sub">Browser probe — not directly comparable</span>
            </div>
            <div className="modal-actions" />
            <button type="button" className="btn modal-close" aria-label="Close" onClick={onClose} disabled={phase === "running"}>
              ×
            </button>
          </div>
        </div>
        <div className="modal-body">
          {phase === "disclosure" && (
            <section className="modal-section">
              <p>
                Your browser will attempt HTTPS connections to up to ~180 sample ad, tracker,
                malware/phishing, newly-registered, and known-good domains. Those connections are
                resolved by <strong>whatever DNS you are currently using</strong> — that is the point:
                it scores your real resolver, including a router or ISP resolver.
              </p>
              <p>
                No page content is loaded, rendered, or executed: requests are no-cors, send no
                credentials and no referrer, and are abandoned as soon as response headers arrive.
                The sample domains will see a connection attempt from your IP address, exactly as
                they would from any visit. Nothing is sent to us or any third party; results stay
                in this browser.
              </p>
              <p>
                Honest limits: a failed connection is <em>inferred</em> as blocked — a dead host or
                broken TLS can mimic a DNS block — and DNSSEC cannot be tested this way, so the
                score is partial (0 of its 10 DNSSEC points) on the same v4 formula as the
                leaderboard.
              </p>
              <button type="button" className="btn btn-primary" onClick={() => void start()}>
                Run the probe
              </button>
            </section>
          )}

          {phase === "running" && (
            <section className="modal-section" role="status">
              <p>
                Probing through your current DNS… {progress.done}
                {progress.total > 0 ? ` / ${progress.total}` : ""} domains
              </p>
              <progress value={progress.done} max={Math.max(progress.total, 1)} style={{ width: "100%" }} />
              <p className="brand-sub">Known-good control domains go first; if they cannot resolve, the run aborts as inconclusive.</p>
            </section>
          )}

          {phase === "error" && (
            <section className="modal-section" role="alert">
              <p>The probe could not run: {error}</p>
              <button type="button" className="btn" onClick={() => setPhase("disclosure")}>Back</button>
            </section>
          )}

          {phase === "done" && result && (
            <section className="modal-section">
              {result.status === "inconclusive-controls" && (
                <p role="alert">
                  <strong>Inconclusive.</strong> Most known-good control domains could not resolve,
                  so this connection cannot distinguish filtering from a broken network. Nothing
                  was scored or saved.
                </p>
              )}
              {result.status === "no-samples" && (
                <p role="alert">
                  <strong>No sample domains available yet.</strong> Real sample domains arrive with
                  the next daily snapshot; try again after it publishes.
                </p>
              )}
              {result.status === "scored" && scored && (
                <>
                  <p>
                    <strong style={{ fontSize: 28 }}>{scored.score ?? "—"}</strong>{" "}
                    <span className="chip">{scored.bandLabel ?? scored.band}</span>{" "}
                    <span className="chip">partial — DNSSEC unmeasured</span>{" "}
                    <span className="chip">browser probe</span>
                  </p>
                  <p>
                    Security {scored.security}/30 · Privacy {scored.privacy ?? "—"}/70
                    {comparison && scored.score !== null && (
                      <>
                        {" "}· leaderboard median {comparison.median}, top {comparison.top} across{" "}
                        {comparison.count} resolvers (daily snapshot, DoH-measured — indicative only)
                      </>
                    )}
                  </p>
                  <table className="leaderboard-table">
                    <thead>
                      <tr><th>Category</th><th>Blocked</th><th>Tested</th><th>Inconclusive</th></tr>
                    </thead>
                    <tbody>
                      {(Object.keys(CATEGORY_LABELS) as ProbeCategory[]).map((cat) => (
                        <tr key={cat}>
                          <td>{CATEGORY_LABELS[cat]}</td>
                          <td>{result.tallies[cat].blocked}</td>
                          <td>{result.tallies[cat].tested}</td>
                          <td>{result.tallies[cat].inconclusive}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  <p className="brand-sub">
                    Sample source: {sampleSource}. Error rate {(result.errorRate * 100).toFixed(1)}%
                    (timed-out probes, excluded from denominators). Saved to History as
                    “My current DNS (browser probe)”.
                  </p>
                </>
              )}
              <button type="button" className="btn" onClick={() => setPhase("disclosure")}>Run again</button>{" "}
              <button type="button" className="btn btn-primary" onClick={onClose}>Done</button>
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
