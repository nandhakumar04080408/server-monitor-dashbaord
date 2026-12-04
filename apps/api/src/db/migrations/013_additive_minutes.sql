-- A minute of an API is now written in parts that ADD UP (the live log, a late log line of a slow request,
-- a second access log, the history read back from rotated logs) instead of each write replacing the minute.
-- The exact sum of response times per minute is needed for that: the average is lat_sum / lat_n.
ALTER TABLE api_stats ADD COLUMN lat_sum REAL NOT NULL DEFAULT 0;
UPDATE api_stats SET lat_sum = avg_ms * lat_n WHERE avg_ms IS NOT NULL AND lat_n > 0;
