CREATE TABLE `sample_snapshots` (
  `id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
  `set_id` text NOT NULL,
  `category` text NOT NULL,
  `domains_json` text NOT NULL,
  `raw_count` integer NOT NULL DEFAULT 0,
  `source_date` text NOT NULL DEFAULT '',
  `fetched_at` integer NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX `sample_snapshots_set_category` ON `sample_snapshots` (`set_id`, `category`);
--> statement-breakpoint
CREATE TABLE `sample_state` (
  `id` integer PRIMARY KEY NOT NULL,
  `current_set_id` text NOT NULL DEFAULT '',
  `updated_at` integer NOT NULL
);
--> statement-breakpoint
ALTER TABLE `test_jobs` ADD COLUMN `sample_set_id` text NOT NULL DEFAULT '';
--> statement-breakpoint
ALTER TABLE `test_jobs` ADD COLUMN `custom_hash` text NOT NULL DEFAULT '';
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `tier1_errors` integer NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `tier2_errors` integer NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE `test_runs` ADD COLUMN `churn_note` text;
