ALTER TABLE `test_jobs` ADD COLUMN `runner_config_version` text NOT NULL DEFAULT 'legacy';
--> statement-breakpoint
ALTER TABLE `test_jobs` ADD COLUMN `throttle_retries` integer NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `test_jobs` ADD COLUMN `pacer_override` text;
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `runner_config_version` text NOT NULL DEFAULT 'legacy';
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `throttle_retries` integer NOT NULL DEFAULT 0;
