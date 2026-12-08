ALTER TABLE `test_runs` ADD COLUMN `scoring_version` integer NOT NULL DEFAULT 2;
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `dnssec_level` text;
