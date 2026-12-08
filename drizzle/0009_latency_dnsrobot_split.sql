ALTER TABLE `test_runs` ADD COLUMN `latency_connect_ms` real;
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `latency_p90_ms` real;
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `latency_pop` text;
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `latency_probe_failures` integer;
