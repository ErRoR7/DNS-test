ALTER TABLE test_runs ADD COLUMN score REAL;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN security_score REAL;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN privacy_score REAL;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN performance_score REAL;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN band TEXT;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN scope TEXT NOT NULL DEFAULT '';
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN score_status TEXT NOT NULL DEFAULT 'complete';
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN tier1_blocked INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN tier1_tested INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN tier2_blocked INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN tier2_tested INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN dnssec_pass INTEGER;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN cname_blocked INTEGER;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN cname_tested INTEGER;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN error_rate REAL;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN error_count INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN total_queries INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN sample_set_id TEXT NOT NULL DEFAULT '';
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN latency_uncached_median_ms REAL;
--> statement-breakpoint
ALTER TABLE test_runs ADD COLUMN latency_uncached_p95_ms REAL;
