-- Rate limits per visitor: for every real visitor IP, per access log, domain and hour, its busiest minute and busiest
-- 10 seconds — a limit is then set from what 99 % of visitors stay under, and the few above it are named.
CREATE TABLE IF NOT EXISTS rate_ips (
  log_id  INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  hour    INTEGER NOT NULL,              -- unix s
  vhost   TEXT    NOT NULL DEFAULT '',
  ip      TEXT    NOT NULL,
  max_min INTEGER NOT NULL,              -- requests in its busiest minute
  max_10s INTEGER NOT NULL,              -- requests in its busiest 10 seconds
  req     INTEGER NOT NULL,              -- requests in the hour
  mins    INTEGER NOT NULL,              -- minutes with a request
  PRIMARY KEY (log_id, hour, vhost, ip)
) WITHOUT ROWID;

-- The sites (Apache ServerName / ServerAlias) that write to each access log: JSON list, '' = not known
ALTER TABLE log_sources ADD COLUMN domains TEXT NOT NULL DEFAULT '';

-- Counted again from the log history at start-up, together with the visitors above (Cloudflare addresses no longer
-- count as visitors)
DELETE FROM rate_stats;
