import { Database } from "bun:sqlite";
import { drizzle, type BunSQLiteDatabase } from "drizzle-orm/bun-sqlite";
import { migrate } from "drizzle-orm/bun-sqlite/migrator";
import { count } from "drizzle-orm";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import * as schema from "./schema";
import type { Run } from "../../shared/types";

export type AppDb = BunSQLiteDatabase<typeof schema>;

export interface AppContext {
  db: AppDb;
  sqlite: Database;
}

/**
 * Opens (or creates) the SQLite database, enables WAL + busy_timeout,
 * runs Drizzle SQL migrations, and seeds initial snapshot runs from
 * `data.json` when the database is brand new.
 */
const REPO_ROOT = resolve(import.meta.dir, "../..");

function resolveRepoPath(rel: string): string {
  const fromCwd = resolve(process.cwd(), rel);
  if (existsSync(fromCwd)) return fromCwd;
  return resolve(REPO_ROOT, rel);
}

/**
 * Read-only sample metadata/domain preview from published `data.json` for fresh
 * local servers whose DB has not yet run `snapshot.ts`. Never inserted into
 * `sample_snapshots` so `refreshSampleSets` cannot carry a capped 60-domain
 * export as a full validated set.
 */
export function readSnapshotSamples(): {
  getSampleInfo?: { samples?: unknown[]; sample_set_id?: string; note?: string | null };
  getSampleDomains?: { sample_set_id?: string; categories?: unknown[] };
} | null {
  const snapshotPath = resolveRepoPath("data.json");
  if (!existsSync(snapshotPath)) return null;
  try {
    const raw = JSON.parse(readFileSync(snapshotPath, "utf8")) as {
      getSampleInfo?: { samples?: unknown[]; sample_set_id?: string; note?: string | null };
      getSampleDomains?: { sample_set_id?: string; categories?: unknown[] };
    };
    return { getSampleInfo: raw.getSampleInfo, getSampleDomains: raw.getSampleDomains };
  } catch {
    return null;
  }
}

export function initDatabase(dbPath = process.env.DNS_TEST_DB ?? resolve(process.cwd(), "app.db")): AppContext {
  const sqlite = new Database(dbPath, { create: true });
  sqlite.exec("PRAGMA journal_mode = WAL;");
  sqlite.exec("PRAGMA busy_timeout = 5000;");
  sqlite.exec("PRAGMA foreign_keys = ON;");

  const db = drizzle(sqlite, { schema });
  const migrationsFolder = resolveRepoPath("drizzle");
  if (existsSync(migrationsFolder)) {
    migrate(db, { migrationsFolder });
  }
  sqlite.exec("CREATE INDEX IF NOT EXISTS idx_test_jobs_status ON test_jobs(status);");
  sqlite.exec("CREATE INDEX IF NOT EXISTS idx_test_runs_created_id ON test_runs(created_at DESC, id DESC);");

  seedFromSnapshotIfEmpty(db);
  return { db, sqlite };
}

function seedFromSnapshotIfEmpty(db: AppDb): void {
  const existing = db.select({ n: count() }).from(schema.testRuns).get();
  if (existing && existing.n > 0) return;

  const snapshotPath = resolveRepoPath("data.json");
  if (!existsSync(snapshotPath)) return;

  try {
    const raw = JSON.parse(readFileSync(snapshotPath, "utf8")) as {
      listRuns?: { runs?: Run[] };
    };
    const runs = raw.listRuns?.runs;
    if (!Array.isArray(runs) || runs.length === 0) return;

    // Insert oldest first so auto-increment IDs roughly preserve chronology
    const ordered = [...runs].sort(
      (a, b) => new Date(a.created_at).getTime() - new Date(b.created_at).getTime(),
    );

    db.transaction((tx) => {
      for (const r of ordered) {
        tx.insert(schema.testRuns)
          .values({
            providerKey: r.provider_key,
            label: r.label,
            groupName: r.group_name,
            dohUrl: r.doh_url,
            isCustom: r.is_custom ? 1 : 0,
            isBaseline: r.is_baseline ? 1 : 0,
            latencyMedianMs: r.latency_median_ms,
            latencyMinMs: r.latency_min_ms,
            latencyP95Ms: r.latency_p95_ms,
            latencyUncachedMedianMs: r.latency_uncached_median_ms,
            latencyUncachedP95Ms: r.latency_uncached_p95_ms,
            latencyConnectMs: r.latency_connect_ms,
            latencyP90Ms: r.latency_p90_ms,
            latencyWarmMedianMs: r.latency_warm_median_ms,
            latencyPop: r.latency_pop,
            latencyProbeFailures: r.latency_probe_failures,
            latencyUnreliable: r.latency_unreliable,
            latencyNote: r.latency_note,
            adsBlocked: r.ads_blocked,
            adsTested: r.ads_tested,
            trackersBlocked: r.trackers_blocked,
            trackersTested: r.trackers_tested,
            malwareBlocked: r.malware_blocked,
            malwareTested: r.malware_tested,
            nrdBlocked: r.nrd_blocked,
            nrdTested: r.nrd_tested,
            adultBlocked: r.adult_blocked ?? 0,
            adultTested: r.adult_tested ?? 0,
            phishingBlocked: r.phishing_blocked ?? 0,
            phishingTested: r.phishing_tested ?? 0,
            correctnessPassed: r.correctness_passed ?? 0,
            correctnessTested: r.correctness_tested ?? 0,
            protocolPoints: r.protocol_points ?? null,
            customBlocked: r.custom_blocked,
            customTested: r.custom_tested,
            score: r.score,
            securityScore: r.security_score,
            privacyScore: r.privacy_score,
            performanceScore: r.performance_score,
            band: r.band,
            scoreFlags: r.score_flags ? JSON.stringify(r.score_flags) : null,
            scope: r.scope,
            scoreStatus: r.score_status,
            tier1Blocked: r.tier1_blocked,
            tier1Tested: r.tier1_tested,
            tier2Blocked: r.tier2_blocked,
            tier2Tested: r.tier2_tested,
            tier1Errors: r.tier1_errors,
            tier2Errors: r.tier2_errors,
            churnNote: r.churn_note,
            dnssecPass: r.dnssec_pass === null ? null : r.dnssec_pass ? 1 : 0,
            dnssecLevel: r.dnssec_level,
            scoringVersion: r.scoring_version,
            runnerConfigVersion: r.runner_config_version,
            throttleRetries: r.throttle_retries,
            cnameBlocked: r.cname_blocked,
            cnameTested: r.cname_tested,
            errorRate: r.error_rate,
            errorCount: 0,
            totalQueries: 0,
            sampleDate: r.sample_date,
            sampleSetId: r.sample_set_id,
            detailJson: null,
            status: r.status,
            error: r.error,
            createdAt: new Date(r.created_at),
          })
          .run();
      }
    });
  } catch (err) {
    console.warn("[db] Skipped seeding from data.json:", err instanceof Error ? err.message : String(err));
  }
}
