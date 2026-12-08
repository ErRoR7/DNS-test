DROP TABLE entries;
--> statement-breakpoint
CREATE TABLE test_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  provider_key TEXT NOT NULL,
  label TEXT NOT NULL,
  group_name TEXT NOT NULL,
  doh_url TEXT NOT NULL,
  is_custom INTEGER NOT NULL DEFAULT 0,
  is_baseline INTEGER NOT NULL DEFAULT 0,
  latency_median_ms REAL,
  latency_min_ms REAL,
  latency_p95_ms REAL,
  ads_blocked INTEGER NOT NULL DEFAULT 0,
  ads_tested INTEGER NOT NULL DEFAULT 0,
  trackers_blocked INTEGER NOT NULL DEFAULT 0,
  trackers_tested INTEGER NOT NULL DEFAULT 0,
  malware_blocked INTEGER NOT NULL DEFAULT 0,
  malware_tested INTEGER NOT NULL DEFAULT 0,
  nrd_blocked INTEGER NOT NULL DEFAULT 0,
  nrd_tested INTEGER NOT NULL DEFAULT 0,
  custom_blocked INTEGER,
  custom_tested INTEGER,
  sample_date TEXT NOT NULL DEFAULT '',
  detail_json TEXT,
  status TEXT NOT NULL DEFAULT 'complete',
  error TEXT,
  created_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE samples (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  category TEXT NOT NULL UNIQUE,
  domains_json TEXT NOT NULL,
  raw_count INTEGER NOT NULL DEFAULT 0,
  source_date TEXT NOT NULL DEFAULT '',
  fetched_at INTEGER NOT NULL
);
--> statement-breakpoint
CREATE TABLE custom_providers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  label TEXT NOT NULL,
  doh_url TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
