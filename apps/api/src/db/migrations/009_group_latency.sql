-- 009: response time per path group per minute (Apache %D, the last field of the access-log line) — the web-server latency chart.
ALTER TABLE access_group_stats ADD COLUMN lat_max INTEGER;                 -- slowest request of the minute (ms)
ALTER TABLE access_group_stats ADD COLUMN lat_sum INTEGER NOT NULL DEFAULT 0;
ALTER TABLE access_group_stats ADD COLUMN lat_n   INTEGER NOT NULL DEFAULT 0;
