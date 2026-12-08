CREATE TABLE `test_jobs` (
	`id` integer PRIMARY KEY AUTOINCREMENT NOT NULL,
	`provider_key` text NOT NULL,
	`label` text NOT NULL,
	`doh_url` text NOT NULL,
	`is_custom` integer DEFAULT 0 NOT NULL,
	`kind` text DEFAULT 'single' NOT NULL,
	`status` text DEFAULT 'queued' NOT NULL,
	`phase` text DEFAULT '' NOT NULL,
	`queries_done` integer DEFAULT 0 NOT NULL,
	`queries_total` integer DEFAULT 0 NOT NULL,
	`run_id` integer,
	`error` text,
	`custom_domains_json` text,
	`created_at` integer NOT NULL,
	`started_at` integer,
	`finished_at` integer,
	`heartbeat_at` integer
);
