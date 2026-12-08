import type { Job } from "../../../shared/types";
import { fmtElapsed, fmtTime } from "../format";
import { JobChip } from "./RunPrimitives";

interface QueuePanelProps {
  jobs: Job[];
  running: number;
  queued: number;
  nowMs: number;
  queuePosition: Map<number, number>;
  onCancel: (jobId: number) => void;
  onRetryFailed?: () => void;
}

export function QueuePanel({
  jobs,
  running,
  queued,
  nowMs,
  queuePosition,
  onCancel,
  onRetryFailed,
}: QueuePanelProps) {
  if (jobs.length === 0) return null;
  const active = running > 0 || queued > 0;
  const failedCount = jobs.filter((j) => j.status === "failed").length;

  return (
    <section aria-label="Test queue" className="panel" style={{ marginBottom: 20 }}>
      <div className="panel-header" style={{ marginBottom: 6 }}>
        <h2 style={{ fontSize: 15 }}>Test queue</h2>
        <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
          <span className="mono dim" style={{ fontSize: 11 }} role="status">
            {active
              ? `${running} running · ${queued} queued — up to 2 workers, never 2 on the same host group`
              : "recent jobs"}
          </span>
          {failedCount > 0 && onRetryFailed && (
            <button type="button" className="btn btn-sm" onClick={onRetryFailed}>
              Retry failed ({failedCount})
            </button>
          )}
        </div>
      </div>
      <ul className="queue-list">
        {jobs.map((j) => (
          <li key={j.id} className="queue-item">
            <div className="queue-item-head">
              <JobChip job={j} position={queuePosition.get(j.id)} />
              <strong>{j.label}</strong>
              {j.kind === "baseline" && <span className="chip">BASELINE</span>}
              {j.throttle_retries > 0 && (
                <span className="chip chip-amber">
                  {j.throttle_retries} THROTTLE RETR{j.throttle_retries === 1 ? "Y" : "IES"}
                </span>
              )}
              <span className="queue-item-time">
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
                  className="btn btn-sm"
                  aria-label={`Cancel queued test for ${j.label}`}
                  onClick={() => onCancel(j.id)}
                >
                  Cancel
                </button>
              )}
            </div>

            {j.status === "running" && (
              <div style={{ marginTop: 8 }}>
                <div
                  className="bar-track"
                  role="img"
                  aria-label={`Progress: ${j.queries_done} of ${j.queries_total} queries`}
                >
                  <div
                    className="bar-fill"
                    style={{
                      width: `${j.queries_total > 0 ? Math.min(100, (j.queries_done / j.queries_total) * 100) : 5}%`,
                      background: "var(--accent)",
                    }}
                  />
                </div>
                <div className="mono dim" style={{ fontSize: 11, marginTop: 4 }}>
                  {j.phase || "Starting"} · {j.queries_done}/{j.queries_total} queries
                </div>
              </div>
            )}

            {j.status === "failed" && j.error && (
              <p style={{ color: "var(--red)", fontSize: 12, margin: "6px 0 0" }}>{j.error}</p>
            )}
          </li>
        ))}
      </ul>
    </section>
  );
}
