-- 007: how often the dashboard fetches an API's data (seconds), set per API.
ALTER TABLE omn_services ADD COLUMN refresh_sec INTEGER NOT NULL DEFAULT 15;
