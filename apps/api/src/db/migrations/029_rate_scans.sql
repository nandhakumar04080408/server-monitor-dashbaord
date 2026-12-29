-- Scans apart from visitors: every IP of an hour is kept with what it is (0 visitor, 1 scanner, 2 crawler / script by its
-- user agent) and the URL prefix of its busiest minute; the paths scanners probed (/.env, /.git/config, wp-login.php …)
-- are kept per IP and hour, for the block rule the Rate limits page writes.
ALTER TABLE rate_ips ADD COLUMN bot INTEGER NOT NULL DEFAULT 0;
ALTER TABLE rate_ips ADD COLUMN top_url TEXT NOT NULL DEFAULT '';

CREATE TABLE IF NOT EXISTS rate_probes (
  log_id INTEGER NOT NULL REFERENCES log_sources(id) ON DELETE CASCADE,
  hour   INTEGER NOT NULL,              -- unix s
  vhost  TEXT    NOT NULL DEFAULT '',
  ip     TEXT    NOT NULL,
  path   TEXT    NOT NULL,              -- without the query string
  status INTEGER NOT NULL,              -- the last answer it got
  hits   INTEGER NOT NULL,
  PRIMARY KEY (log_id, hour, vhost, ip, path)
) WITHOUT ROWID;

-- counted again from the log history at start-up with the scanners told apart
DELETE FROM rate_stats;
DELETE FROM rate_ips;
